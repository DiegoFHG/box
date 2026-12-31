// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package options

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DiegoFHG/box/internal/history"
)

// folder is one -v: a place on this server that the sandbox can see.
type folder struct {
	Host, Inside string
	Write        bool
}

func (f folder) String() string {
	mode := "ro"
	if f.Write {
		mode = "rw"
	}
	return f.Host + ":" + f.Inside + ":" + mode
}

var (
	// Sharing any of these, or a folder that holds one, would hand over the server or box itself.
	neverShared = []string{"/proc", "/sys", "/dev", "/run", "/var/lib/box", "/var/lib/containerd", "/var/lib/docker"}
	// Changing these would change what this server runs.
	neverWritten = []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root/.ssh", "/var/spool/cron"}
)

func within(path, dir string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

func parseFolder(s string) (folder, error) {
	fail := func(format string, a ...any) (folder, error) {
		return folder{}, fmt.Errorf("-v %q: "+format, append([]any{s}, a...)...)
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" {
		return fail("use FOLDER:PATH, or FOLDER:PATH:rw to let the program change it")
	}
	f := folder{Inside: filepath.Clean(parts[1])}
	if len(parts) == 3 {
		switch parts[2] {
		case "rw":
			f.Write = true
		case "ro":
		default:
			return fail("use ro or rw after the last colon")
		}
	}
	if !strings.Contains(parts[0], "/") && parts[0] != "." {
		return fail("named volumes are not supported; use a folder such as ./%s", parts[0])
	}
	abs, err := filepath.Abs(parts[0])
	if err != nil {
		return fail("%v", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if errors.Is(err, os.ErrNotExist) {
		return fail("%s does not exist on this server; create it first", abs)
	}
	if err != nil {
		return fail("%v", err)
	}
	if real != abs { // an earlier run may have planted the link
		return fail("this is a link to %s; name that folder directly if you mean it", history.Printable(real, false))
	}
	st, err := os.Stat(real)
	if err != nil {
		return fail("%v", err)
	}
	if !st.IsDir() && !st.Mode().IsRegular() {
		return fail("only folders and ordinary files can be shared")
	}
	f.Host = real
	for _, p := range neverShared {
		if within(real, p) || within(p, real) {
			return fail("%s is never shared with a sandbox", p)
		}
	}
	for _, p := range neverWritten {
		if f.Write && (within(real, p) || within(p, real)) {
			return fail("%s can only be shared read-only", p)
		}
	}
	if !filepath.IsAbs(parts[1]) || f.Inside == "/" {
		return fail("the path in the sandbox must be a full path such as /data")
	}
	for _, p := range []string{"/proc", "/sys", "/dev"} {
		if within(f.Inside, p) {
			return fail("%s in the sandbox cannot be replaced", p)
		}
	}
	return f, nil
}

// CodeFolder checks the folder given with --code.
func CodeFolder(s string) (string, error) {
	if !strings.Contains(s, "/") {
		s = "./" + s
	}
	f, err := parseFolder(s + ":" + CodeInside)
	if err != nil {
		return "", errors.New(strings.Replace(err.Error(), "-v", "--code", 1))
	}
	if st, err := os.Stat(f.Host); err != nil || !st.IsDir() {
		return "", fmt.Errorf("--code %q: give the folder that holds the code", s)
	}
	return f.Host, nil
}

// OutFolder checks the folder for the files that a run hands back. It has to be empty, so that a file from
// the sandbox never takes the place of one that somebody relies on, such as a Makefile or a git hook.
func OutFolder(s string) (string, error) {
	path := s
	if !strings.Contains(path, "/") {
		path = "./" + path
	}
	f, err := parseFolder(path + ":/out:rw")
	if err != nil {
		return "", errors.New(strings.Replace(err.Error(), "-v", "--out", 1))
	}
	entries, err := os.ReadDir(f.Host)
	if err != nil {
		return "", fmt.Errorf("--out %q: %w", s, err)
	}
	if len(entries) > 0 {
		return "", fmt.Errorf("--out %q: this folder is not empty; give an empty one", s)
	}
	return f.Host, nil
}
