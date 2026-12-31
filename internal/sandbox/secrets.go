// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/secrets"
)

// With --secret, a program gets a stand-in for a key, in a variable. Requests to the hosts of that secret go through a
// gateway outside the sandbox (internal/secrets), which puts the key in its place. The key itself never enters the sandbox.

const secretUsage = "use: box secret, box secret add NAME HOST..., or box secret remove NAME; see: box help"

// Where programs look for the authorities that they trust.
var trustVariables = []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "DENO_CERT", "AWS_CA_BUNDLE"}

const trustInside = filesInside + "/ca.pem"

// Secret is "box secret".
func Secret(args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		return listSecrets(false)
	case len(args) == 1 && args[0] == "--json":
		return listSecrets(true)
	case args[0] == "remove" && len(args) == 2:
		if err := secrets.Remove(args[1]); err != nil {
			return 1, err
		}
		return 0, nil
	case args[0] == "add" && len(args) > 1:
		return addSecret(args[1:])
	}
	return 2, errors.New(secretUsage)
}

func addSecret(args []string) (int, error) {
	s := &secrets.Secret{Time: time.Now()}
	fs := flag.NewFlagSet("secret add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Func("header", "", func(v string) error { s.Headers = append(s.Headers, v); return nil })
	fs.Func("query", "", func(v string) error { s.Query = append(s.Query, v); return nil })
	fs.BoolVar(&s.Path, "path", false, "")
	region := ""
	fs.StringVar(&region, "aws", "", "")
	var places []string
	for len(args) > 0 { // options may stand anywhere
		if err := fs.Parse(args); err != nil {
			return 2, fmt.Errorf("%w; the options here are --header NAME, --query NAME, --path and --aws REGION", err)
		}
		if args = fs.Args(); len(args) > 0 {
			places, args = append(places, args[0]), args[1:]
		}
	}
	if len(places) < 2 || !secrets.ValidName(places[0]) {
		return 2, errors.New("use: box secret add NAME HOST..., for example: box secret add EXAMPLE_API_KEY api.example.com")
	}
	name := places[0]
	s.Name = name
	for _, p := range places[1:] {
		var hosts []secrets.Host
		var err error
		if region != "" {
			hosts, err = secrets.AWSHosts(p, region)
		} else {
			hosts = make([]secrets.Host, 1)
			hosts[0], err = secrets.ParseHost(p)
		}
		if err != nil {
			return 2, err
		}
		for _, h := range hosts {
			if !slices.Contains(s.Hosts, h) {
				s.Hosts = append(s.Hosts, h)
			}
		}
	}
	if region != "" {
		s.AWS = &secrets.AWS{Region: region}
		text, err := readAWS()
		if err != nil {
			return 125, err
		}
		if err := s.AWSKeys(text); err != nil {
			return 2, err
		}
	} else {
		value, err := readSecret(name)
		if err != nil {
			return 125, err
		}
		s.Value = value
	}
	if err := s.Save(); err != nil {
		return 2, err
	}
	fmt.Printf("%s is kept; use it with: box run --secret %s\n", name, name)
	return 0, nil
}

func readAWS() (text string, err error) {
	if !isTerminal(0) {
		return readSecret("")
	}
	for _, n := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN (Enter if there is none)"} {
		v, err := readSecret(n)
		if err != nil {
			return "", err
		}
		n, _, _ = strings.Cut(n, " ")
		text += n + "=" + v + "\n"
	}
	return text, nil
}

// readSecret takes the key from standard input, so that it is in no list of processes and no shell history.
func readSecret(name string) (string, error) {
	fd := int(os.Stdin.Fd())
	if t, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		quiet := *t
		quiet.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TCSETSF, &quiet); err != nil {
			return "", err
		}
		defer func() {
			unix.IoctlSetTermios(fd, unix.TCSETSF, t)
			fmt.Fprintln(os.Stderr)
		}()
		fmt.Fprintf(os.Stderr, "Value of %s (not shown): ", name)
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no value given")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	return strings.TrimRight(string(b), "\r\n"), err
}

func listSecrets(asJSON bool) (int, error) {
	all, err := secrets.List()
	type entry struct {
		Name  string    `json:"name"`
		Hosts []string  `json:"hosts"`
		Added time.Time `json:"added"`
		Where string    `json:"where"`
	}
	list := []entry{}
	for _, s := range all {
		list = append(list, entry{s.Name, s.Names(), s.Time, s.Where()})
	}
	if asJSON {
		err = errors.Join(err, json.NewEncoder(os.Stdout).Encode(list))
	} else if len(list) == 0 {
		fmt.Println("none kept; for example: box secret add EXAMPLE_API_KEY api.example.com")
	} else {
		fmt.Printf("%-24s %-18s %-32s %s\n", "NAME", "ADDED", "HOSTS", "GOES INTO")
		for _, e := range list {
			fmt.Printf("%-24s %-18s %-32s %s\n", e.Name, e.Added.Local().Format("2006-01-02 15:04"), strings.Join(e.Hosts, ", "), e.Where)
		}
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// useSecrets finds out which hosts the secrets of a run are for.
func useSecrets(o *options.Options) error {
	if len(o.Secrets) == 0 || o.GatewayNames != nil {
		return nil
	}
	o.GatewayNames = map[string]bool{}
	taken := map[string]string{} // which secret a variable belongs to
	for _, n := range o.Secrets {
		s, err := secrets.Load(n)
		if err != nil {
			return err
		}
		for _, v := range s.Variables() {
			if taken[v] != "" {
				return fmt.Errorf("the secrets %s and %s both need the variable %s, so one run can have only one of them", taken[v], n, v)
			}
			if slices.ContainsFunc(o.Env, func(e string) bool { return strings.HasPrefix(e, v+"=") }) {
				return fmt.Errorf("-e %s: this variable is for the secret %s", v, n)
			}
			taken[v] = n
		}
		for _, h := range s.Hosts {
			o.GatewayNames[h.Name] = true
			if !slices.Contains(o.GatewayPorts, h.Port) {
				o.GatewayPorts = append(o.GatewayPorts, h.Port)
			}
		}
		for _, h := range s.Names() {
			if !slices.Contains(o.GatewayText, h) {
				o.GatewayText = append(o.GatewayText, h)
			}
		}
	}
	return nil
}

// secretsKey changes when a secret does, so that no ready sandbox with an old one is used.
func secretsKey(o *options.Options) (all []secrets.Secret, err error) {
	for _, n := range o.Secrets {
		s, err := secrets.Load(n)
		if err != nil {
			return nil, err
		}
		all = append(all, *s)
	}
	return all, nil
}

// gateway is what one run needs to use its secrets.
type gateway struct {
	config   secrets.Config
	env      []string
	defaults []string // unless the user or the image says otherwise
	trust    []byte   // the authorities that the sandbox trusts
	keep     *os.File
	cmd      *exec.Cmd
}

func newGateway(ctx context.Context, client *containerd.Client, image containerd.Image, id string, o *options.Options) (*gateway, error) {
	g := &gateway{config: secrets.Config{Ports: o.GatewayPorts, DNS: o.DNS, Blocked: network.Blocked(o.BlockNet)}}
	for _, n := range o.Secrets {
		s, err := secrets.Load(n)
		if err != nil {
			return nil, err
		}
		for _, h := range s.Hosts {
			if !o.GatewayNames[h.Name] || !slices.Contains(o.GatewayPorts, h.Port) {
				return nil, fmt.Errorf("the secret %s was changed just now; try again", n)
			}
		}
		w := secrets.NewSwap(s)
		g.config.Secrets = append(g.config.Secrets, w)
		if s.AWS != nil {
			g.env = append(g.env, "AWS_ACCESS_KEY_ID="+w.StandinID, "AWS_SECRET_ACCESS_KEY="+w.Standin)
			g.defaults = append(g.defaults, "AWS_REGION="+s.AWS.Region, "AWS_DEFAULT_REGION="+s.AWS.Region)
		} else {
			g.env = append(g.env, n+"="+w.Standin)
		}
	}
	var names []string
	for n := range o.GatewayNames {
		names = append(names, n)
	}
	var err error
	if g.config.Cert, g.config.Key, err = secrets.NewAuthority(names); err != nil {
		return nil, err
	}
	roots, err := imageRoots(ctx, client, image, id)
	if err != nil {
		return nil, fmt.Errorf("look into the image: %w", err)
	}
	g.trust = append(append(roots, '\n'), secrets.PEM(g.config.Cert)...)
	return g, nil
}

// variables are what the sandbox gets. Those for trust leave alone what the image or the user has set.
func (g *gateway) variables(have []string) []string {
	add, defaults := slices.Clone(g.env), slices.Clone(g.defaults)
	for _, n := range trustVariables {
		defaults = append(defaults, n+"="+trustInside)
	}
	for _, d := range defaults {
		n, _, _ := strings.Cut(d, "=")
		if !slices.ContainsFunc(have, func(e string) bool { return strings.HasPrefix(e, n+"=") }) {
			add = append(add, d)
		}
	}
	return add
}

// start hands over the listeners and the keys, and passes the gateway's notes to the history.
func (g *gateway) start(o *options.Options, n *network.Network, hist *history.Record) error {
	settings, keep, err := os.Pipe()
	if err != nil {
		return err
	}
	defer settings.Close()
	notes, write, err := os.Pipe()
	if err != nil {
		keep.Close()
		return err
	}
	defer write.Close()
	g.keep = keep
	cmd := exec.Command("/proc/self/exe", "gateway")
	cmd.Args[0] = "box-gateway"
	cmd.Dir, cmd.Env, cmd.Stderr = "/", []string{"GOMAXPROCS=2"}, options.HelperErrors(o)
	for _, v := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} { // for a server with its own authorities
		if s := os.Getenv(v); s != "" {
			cmd.Env = append(cmd.Env, v+"="+s)
		}
	}
	cmd.ExtraFiles = append([]*os.File{settings, write}, n.Gateway...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: unix.CLONE_NEWIPC}
	if err := cmd.Start(); err != nil {
		notes.Close()
		return err
	}
	g.cmd = cmd
	n.CloseGateway()
	go func() {
		defer notes.Close()
		d := json.NewDecoder(notes)
		for {
			var e secrets.Note
			if d.Decode(&e) != nil {
				break
			}
			hist.Add(protocol.Event{Type: "request", Proto: e.Method, Name: e.URL, Result: e.Result})
		}
		cmd.Wait()
	}()
	return json.NewEncoder(keep).Encode(g.config)
}

// stop ends the gateway, which notices that its settings are closed.
func (g *gateway) stop() {
	if g.keep != nil {
		g.keep.Close()
	}
	if g.cmd != nil {
		g.cmd.Process.Kill()
	}
}

// imageRoots are the certificate authorities that an image comes with, if any. They are kept for the next runs.
func imageRoots(ctx context.Context, client *containerd.Client, image containerd.Image, id string) ([]byte, error) {
	known := filepath.Join(imagesDir, image.Target().Digest.Encoded()+"-roots")
	if b, err := os.ReadFile(known); err == nil {
		return b, nil
	}
	var found []byte
	err := lookInto(ctx, client, image, "roots-"+id, func(root *os.Root) bool {
		for _, name := range []string{"etc/ssl/certs/ca-certificates.crt", "etc/pki/tls/certs/ca-bundle.crt", "etc/ssl/cert.pem"} {
			f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if err != nil {
				continue
			}
			st, err := f.Stat()
			if err == nil && st.Mode().IsRegular() && st.Size() < 4<<20 {
				found, _ = io.ReadAll(io.LimitReader(f, 4<<20))
			}
			f.Close()
			if len(found) > 0 {
				return true
			}
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(imagesDir, 0o700); err != nil {
		return nil, err
	}
	return found, os.WriteFile(known, found, 0o600)
}
