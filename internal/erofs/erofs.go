// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package erofs writes folders as read-only EROFS images.
package erofs

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// This file writes EROFS images, Linux's format for read-only file trees. A sandbox that runs from such
// images needs no files of the server: gVisor reads the image itself, and starts no process that opens
// files for it. The images are read only by gVisor, inside the sandbox. This server never mounts them.
//
// Files are not compressed, so that sandboxes with the same image share one copy in memory.

const (
	packBlock  = 4096
	packInode  = 64 // the longer of the format's two kinds
	packNid    = 32 // inodes are numbered by their place, in steps of this
	packMeta   = 1  // the block where the inodes start
	maxPacked  = 1 << 40
	maxEntries = 5_000_000
)

// Tree is one file, folder or link in an image.
type Tree struct {
	mode     uint32 // as in stat
	uid, gid uint32
	Mtime    int64
	data     []byte // of a link or a file made here
	size     int64
	open     func() (io.ReadCloser, error) // for a file read from disk
	Children map[string]*Tree

	names     []string // sorted, with "." and ".."
	ino, link uint32
	at        int64 // the inode's place, in bytes from the start of the inodes
	block     uint32
	inline    bool // small contents follow the inode directly
	parent    *Tree
}

func Dir() *Tree {
	return &Tree{mode: unix.S_IFDIR | 0o755, Children: map[string]*Tree{}}
}

func File(b []byte, mode uint32) *Tree {
	return &Tree{mode: unix.S_IFREG | mode, data: b, size: int64(len(b))}
}

func Link(to string) *Tree {
	return &Tree{mode: unix.S_IFLNK | 0o777, data: []byte(to), size: int64(len(to))}
}

func (p *Tree) Kind() uint32 { return p.mode & unix.S_IFMT }

// Folder returns the folder at a full path, and makes it if there is none. Anything else in its place is replaced.
func (p *Tree) Folder(name string) *Tree {
	for _, n := range strings.Split(strings.Trim(path.Clean("/"+name), "/"), "/") {
		if n == "" {
			continue
		}
		c := p.Children[n]
		if c == nil || c.Kind() != unix.S_IFDIR {
			c = Dir()
			p.Children[n] = c
		}
		p = c
	}
	return p
}

// Read describes a folder of this server. It never follows a link out of it. With plain set, owners are
// left out and everything can be read inside, whatever the permissions here.
func Read(root *os.Root, plain bool) (*Tree, error) {
	type identity struct{ dev, ino uint64 }
	seen := map[identity]*Tree{}
	count := 0
	var total int64
	var read func(name string) (*Tree, error)
	read = func(name string) (*Tree, error) {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("unexpected file information")
		}
		if count++; count > maxEntries {
			return nil, fmt.Errorf("more than %d files", maxEntries)
		}
		p := &Tree{mode: st.Mode, uid: st.Uid, gid: st.Gid, Mtime: st.Mtim.Sec}
		if plain {
			p.uid, p.gid = 0, 0
			perm := uint32(0o644)
			if p.Kind() != unix.S_IFREG || st.Mode&0o111 != 0 {
				perm = 0o755
			}
			p.mode = p.Kind() | perm
		}
		switch p.Kind() {
		case unix.S_IFDIR:
			p.Children = map[string]*Tree{}
			d, err := root.Open(name)
			if err != nil {
				return nil, err
			}
			names, err := d.Readdirnames(-1)
			d.Close()
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				c, err := read(path.Join(name, n))
				if err != nil {
					return nil, err
				}
				if c != nil {
					p.Children[n] = c
				}
			}
		case unix.S_IFLNK:
			to, err := root.Readlink(name)
			if err != nil {
				return nil, err
			}
			p.data, p.size = []byte(to), int64(len(to))
		case unix.S_IFREG:
			id := identity{uint64(st.Dev), st.Ino}
			if old := seen[id]; old != nil {
				return old, nil
			}
			if st.Nlink > 1 {
				seen[id] = p
			}
			p.size = st.Size
			if total += p.size; total > maxPacked {
				return nil, errors.New("too large")
			}
			p.open = func() (io.ReadCloser, error) {
				f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
				if err != nil {
					return nil, err
				}
				if now, err := f.Stat(); err != nil || !os.SameFile(info, now) || now.Size() != info.Size() {
					f.Close()
					return nil, fmt.Errorf("%s changed while it was read", name)
				}
				return f, nil
			}
		default:
			return nil, nil // devices, pipes and sockets have no use in a sandbox
		}
		return p, nil
	}
	return read(".")
}

// Write writes a tree as an image.
func Write(out io.Writer, root *Tree) error {
	// First every file gets its number and its place, folders before what is in them.
	var all []*Tree
	var visit func(p, parent *Tree) error
	visit = func(p, parent *Tree) error {
		p.link++
		if p.ino != 0 {
			return nil // another name of a file that is already in
		}
		p.parent = parent
		all = append(all, p)
		p.ino = uint32(len(all))
		if p.Kind() != unix.S_IFDIR {
			return nil
		}
		p.names = []string{".", ".."}
		for n, c := range p.Children {
			if n == "" || n == "." || n == ".." || len(n) > 255 || strings.ContainsAny(n, "/\x00") {
				return fmt.Errorf("a file name that cannot be used: %q", n)
			}
			if c.Kind() == unix.S_IFDIR {
				p.link++
			}
			p.names = append(p.names, n)
		}
		p.link++ // its own "."
		slices.Sort(p.names)
		p.size = folderSize(p.names)
		for _, n := range p.names {
			if c := p.Children[n]; c != nil {
				if err := visit(c, p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(root, root); err != nil {
		return err
	}
	at := int64(0)
	for _, p := range all {
		need := int64(packInode)
		if p.size > 0 && packInode+p.size <= packBlock {
			p.inline = true
			need += p.size
		}
		if at/packBlock != (at+need-1)/packBlock { // an inode and its contents stay in one block
			at = (at/packBlock + 1) * packBlock
		}
		p.at = at
		at = (at + need + packNid - 1) / packNid * packNid
	}
	metaBlocks := (at + packBlock - 1) / packBlock
	next := packMeta + metaBlocks
	for _, p := range all {
		if p.size > 0 && !p.inline {
			p.block = uint32(next)
			next += (p.size + packBlock - 1) / packBlock
		}
	}
	if next > math.MaxUint32 {
		return errors.New("too large")
	}

	w := &counting{w: bufio.NewWriterSize(out, 1<<20)}
	le := binary.LittleEndian
	head := make([]byte, packBlock)
	sb := head[1024:]
	le.PutUint32(sb[0:], 0xE0F5E1E2)
	sb[12] = 12 // 4096 bytes a block
	le.PutUint16(sb[14:], uint16(root.at/packNid))
	le.PutUint64(sb[16:], uint64(len(all)))
	le.PutUint32(sb[36:], uint32(next))
	le.PutUint32(sb[40:], packMeta)
	w.Write(head)
	for _, p := range all {
		w.pad(packMeta*packBlock + p.at)
		b := make([]byte, packInode)
		layout := uint16(0)
		if p.inline {
			layout = 2
		}
		le.PutUint16(b[0:], 1|layout<<1)
		le.PutUint16(b[4:], uint16(p.mode))
		le.PutUint64(b[8:], uint64(p.size))
		le.PutUint32(b[16:], p.block)
		le.PutUint32(b[20:], p.ino)
		le.PutUint32(b[24:], p.uid)
		le.PutUint32(b[28:], p.gid)
		le.PutUint64(b[32:], uint64(p.Mtime))
		le.PutUint32(b[44:], p.link)
		w.Write(b)
		if p.inline {
			if err := p.contents(w); err != nil {
				return err
			}
		}
	}
	w.pad((packMeta + metaBlocks) * packBlock)
	for _, p := range all {
		if p.size > 0 && !p.inline {
			w.pad(int64(p.block) * packBlock)
			if err := p.contents(w); err != nil {
				return err
			}
		}
	}
	w.pad(next * packBlock)
	return cmp.Or(w.err, w.w.Flush())
}

// contents writes exactly size bytes.
func (p *Tree) contents(w *counting) error {
	start := w.n
	switch {
	case p.Kind() == unix.S_IFDIR:
		p.entries(w)
	case p.open != nil:
		f, err := p.open()
		if err != nil {
			return err
		}
		_, err = io.Copy(w, io.LimitReader(f, p.size))
		f.Close()
		if err != nil {
			return err
		}
	default:
		w.Write(p.data)
	}
	if w.err == nil && w.n-start != p.size {
		return errors.New("a file changed while it was read")
	}
	return w.err
}

// A folder is a list of blocks. Each starts with 12 bytes for every entry, and the names follow.
const packEntry = 12

func folderBlocks(names []string) (blocks [][]string) {
	first, used := 0, 0
	for i, n := range names {
		if used+packEntry+len(n) > packBlock {
			blocks = append(blocks, names[first:i])
			first, used = i, 0
		}
		used += packEntry + len(n)
	}
	return append(blocks, names[first:])
}

func folderSize(names []string) int64 {
	blocks := folderBlocks(names)
	size := int64(len(blocks)-1) * packBlock
	for _, n := range blocks[len(blocks)-1] {
		size += packEntry + int64(len(n))
	}
	return size
}

func (p *Tree) entries(w *counting) {
	le := binary.LittleEndian
	blocks := folderBlocks(p.names)
	for i, names := range blocks {
		var head, text bytes.Buffer
		for _, n := range names {
			c := p.Children[n]
			switch n {
			case ".":
				c = p
			case "..":
				c = p.parent
			}
			e := make([]byte, packEntry)
			le.PutUint64(e[0:], uint64(c.at/packNid))
			le.PutUint16(e[8:], uint16(len(names)*packEntry+text.Len()))
			e[10] = map[uint32]byte{unix.S_IFREG: 1, unix.S_IFDIR: 2, unix.S_IFLNK: 7}[c.Kind()]
			head.Write(e)
			text.WriteString(n)
		}
		head.Write(text.Bytes())
		if i < len(blocks)-1 {
			head.Write(make([]byte, packBlock-head.Len()))
		}
		w.Write(head.Bytes())
	}
}

type counting struct {
	w   *bufio.Writer
	n   int64
	err error
}

func (c *counting) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	c.err = cmp.Or(c.err, err)
	return n, err
}

var zeros [packBlock]byte

func (c *counting) pad(to int64) {
	for c.n < to && c.err == nil {
		c.Write(zeros[:min(int64(len(zeros)), to-c.n)])
	}
}

// Complete tells whether a file is an image with nothing missing at its end.
func Complete(name string) bool {
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 128)
	st, err := f.Stat()
	if err != nil {
		return false
	}
	if _, err := f.ReadAt(b, 1024); err != nil {
		return false
	}
	return binary.LittleEndian.Uint32(b) == 0xE0F5E1E2 && int64(binary.LittleEndian.Uint32(b[36:]))*packBlock == st.Size()
}
