// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package options reads the command line and policy files.
package options

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

var runName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

var secretName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

// CodeInside is where a function finds its code.
const CodeInside = protocol.CodeInside

// RuleNames are the rules that --allow can turn off.
var RuleNames = map[string][]protocol.Rule{"ptrace": {protocol.RulePtrace}, "lost-events": {protocol.RuleLost, protocol.RuleFull}, "launch-rate": {protocol.RuleRate}}

type Options struct {
	Image     string
	Args      []string
	Container bool // an ordinary container instead of a function
	Strict    bool
	KVM       bool   // let gVisor use KVM
	Code      string // the folder given with --code, and its image
	CodeFile  string
	Snapshot  bool   // start from a copy saved after loading
	JSON      bool   // describe the run as one JSON object
	Work      bool   // start in a writable folder
	Mark      string // what comes before those files in the sandbox's output
	Out       string // the folder for the files that the run hands back
	Layer     string // in a build, the file for what the sandbox changed in the image
	Build     struct {
		File   string // the recipe, in the folder that Image names
		Tar    string // where to save the image too
		Update bool   // look for newer versions
		Step   string // what the history calls the step
	}
	Restore    string // that copy
	Save       string // where to save it, in the run that makes it
	Stdin, TTY bool
	Env        []string
	Workdir    string
	Entrypoint string
	User       string // for containers; never root

	Net      string // off, internet or list
	Allow    []destination
	BlockNet []netip.Prefix
	Secrets  []string // names; see box secret
	DNS      netip.AddrPort

	// Set by box itself, from the secrets.
	GatewayNames map[string]bool
	GatewayPorts []uint16
	GatewayText  []string // for people
	GatewayEnv   func(have []string) []string
	GatewayFiles map[string][]byte

	Memory int64
	Disk   int64
	CPUs   float64
	PIDs   int64
	Time   time.Duration

	TraceFiles  bool
	ImageMemory bool // leave out box's memory library

	Name        string
	Join        []string // networks shared with other sandboxes
	Detached    bool
	ID          string        // the run's number, once it has one
	Capture     [2]*os.File   // where output and errors go, if not to box's own
	Session     bool          // takes one command after another
	Idle        time.Duration // how long it stays without one
	SessionArgs []string      // what it was started with
	RestoreKey  string        // what a saved session was made with
	Held        bool          // a ready sandbox, waiting for its command
	Folders     []folder
	Ports       []Port
	Kill        map[protocol.Rule]bool
	Programs    []string // the only ones that may be launched, if any
}

// destination is one --allow-net entry: a name or an address, and a TCP port.
type destination struct {
	Name string
	Addr netip.Addr
	Port uint16
}

func (d destination) String() string {
	if d.Name != "" {
		return d.Name + ":" + strconv.Itoa(int(d.Port))
	}
	return netip.AddrPortFrom(d.Addr, d.Port).String()
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

// Docker options that box leaves out on purpose, and what to say about them.
var refused = map[string]string{
	"privileged": "it removes the isolation box exists for",
	"cap-add":    "extra capabilities are not supported",
	"device":     "host devices are not shared with sandboxes",
	"pid":        "the host's process list is never shared",
	"ipc":        "the host's memory segments are never shared",
	"mount":      "use -v FOLDER:PATH",
}

func Parse(args []string) (*Options, error) { return parse(args, "run") }

// ParseSession reads the options of a session: a function that takes its commands later.
func ParseSession(args []string) (*Options, error) {
	o, err := parse(args, "session")
	if err != nil {
		return nil, err
	}
	o.Session, o.SessionArgs, o.Work, o.Detached = true, args, true, true
	return o, nil
}

// What a session's options leave to its commands, or cannot do.
var notForSessions = []string{"i", "t", "it", "ti", "d", "detach", "code", "json", "work", "out", "snapshot", "entrypoint", "w", "container", "strict"}

// buildDefaults come before the options of whoever asks, so those win. What a step writes counts as memory.
var buildDefaults = []string{"--container=false", "--memory", "4g", "--cpus", "2", "--pids", "512", "--time", "15m"}

var notForBuilds = append([]string{"allow", "only-program", "secret", "join", "p", "publish", "v", "volume", "u", "user", "disk"}, notForSessions[:len(notForSessions)-2]...)

// ParseBuild reads the options of box build. Limits and network are for each step.
func ParseBuild(args []string) (*Options, error) {
	o, err := parse(append(slices.Clone(buildDefaults), args...), "build")
	if err != nil {
		return nil, err
	}
	if len(o.Args) > 0 {
		return nil, errors.New("use: box build --name NAME [options] FOLDER")
	}
	o.Programs = nil
	// Installers start many programs at once, and what they do is recorded all the same.
	for _, r := range []protocol.Rule{protocol.RuleRate, protocol.RuleLost, protocol.RuleFull} {
		o.Kill[r] = false
	}
	return o, nil
}

func parse(args []string, kind string) (*Options, error) {
	session, build := kind == "session", kind == "build"
	o := &Options{}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(discard{})
	var both bool
	var memory, disk, limit, dns string
	var allow, block, env, rules, programs, folders, ports, join, secrets listFlag
	fs.Var(&join, "join", "")
	var policyFile string
	fs.BoolVar(&o.Detached, "d", false, "")
	fs.BoolVar(&o.Detached, "detach", false, "")
	fs.StringVar(&o.Name, "name", "", "")
	fs.StringVar(&policyFile, "policy", "", "")
	fs.Var(&folders, "v", "")
	fs.Var(&folders, "volume", "")
	fs.Var(&ports, "p", "")
	fs.Var(&ports, "publish", "")
	fs.Var(&rules, "allow", "")
	fs.Var(&programs, "only-program", "")
	fs.BoolVar(&o.Stdin, "i", false, "")
	fs.BoolVar(&o.TTY, "t", false, "")
	fs.BoolVar(&both, "it", false, "")
	fs.BoolVar(&both, "ti", false, "")
	fs.BoolVar(&o.Container, "container", false, "")
	fs.BoolVar(&o.Snapshot, "snapshot", false, "")
	fs.StringVar(&o.Code, "code", "", "")
	fs.BoolVar(&o.JSON, "json", false, "")
	fs.BoolVar(&o.Work, "work", false, "")
	fs.StringVar(&o.Out, "out", "", "")
	fs.BoolVar(&o.Strict, "strict", false, "")
	fs.BoolVar(&o.KVM, "kvm", false, "")
	fs.StringVar(&o.Net, "net", "", "")
	fs.StringVar(&o.Net, "network", "", "")
	fs.Var(&allow, "allow-net", "")
	fs.Var(&block, "block-net", "")
	fs.StringVar(&dns, "dns", "", "")
	fs.Var(&secrets, "secret", "")
	fs.Var(&env, "e", "")
	fs.Var(&env, "env", "")
	fs.BoolVar(&o.TraceFiles, "trace-files", false, "")
	fs.BoolVar(&o.ImageMemory, "image-memory", false, "")
	fs.StringVar(&o.Workdir, "w", "", "")
	fs.StringVar(&o.Entrypoint, "entrypoint", "", "")
	fs.StringVar(&o.User, "user", "", "")
	fs.StringVar(&o.User, "u", "", "")
	fs.StringVar(&memory, "memory", "", "")
	fs.StringVar(&disk, "disk", "", "")
	fs.Float64Var(&o.CPUs, "cpus", 0, "")
	fs.Int64Var(&o.PIDs, "pids", 0, "")
	fs.StringVar(&limit, "time", "", "")
	idle := ""
	if session {
		fs.StringVar(&idle, "idle", "15m", "")
	}
	if build {
		fs.StringVar(&o.Build.File, "f", "", "")
		fs.StringVar(&o.Build.Tar, "tar", "", "")
		fs.BoolVar(&o.Build.Update, "update", false, "")
	}
	fs.Bool("rm", true, "") // accepted for Docker habits; runs are always removed

	if err := fs.Parse(args); err != nil {
		if name, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: -"); ok {
			if why := refused[name]; why != "" {
				return nil, fmt.Errorf("--%s is not available: %s", name, why)
			}
			return nil, fmt.Errorf("unknown option %q; try: box help", name)
		}
		return nil, err
	}
	if fs.NArg() == 0 && build {
		return nil, errors.New("no folder given; for example: box build --name data .")
	}
	if fs.NArg() == 0 {
		return nil, errors.New("no image given; for example: box run -it python:3.13")
	}
	o.Image, o.Args = fs.Arg(0), fs.Args()[1:]
	if both {
		o.Stdin, o.TTY = true, true
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if session {
		for _, n := range notForSessions {
			if set[n] {
				return nil, fmt.Errorf("a session does not take %s; box session run has -i, -e, -w, --code, --out and --json for each command", map[bool]string{true: "-" + n, false: "--" + n}[len(n) < 3])
			}
		}
		if len(o.Args) > 0 {
			return nil, errors.New("a session starts without a command; give each one to: box session run SESSION COMMAND")
		}
		var err error
		if idle == "0" || idle == "none" {
		} else if o.Idle, err = time.ParseDuration(idle); err != nil || o.Idle <= 0 {
			return nil, fmt.Errorf("--idle: %q is not a duration such as 15m", idle)
		}
	}
	if build {
		for _, n := range notForBuilds {
			if set[n] {
				return nil, fmt.Errorf("box build does not take %s; it has the options for limits, network and variables", map[bool]string{true: "-" + n, false: "--" + n}[len(n) < 3])
			}
		}
	}
	from := defaultPolicy
	if set["policy"] {
		from = policyFile
	}
	pol, err := readPolicy(from, !set["policy"])
	if err != nil {
		return nil, err
	}
	if !set["container"] {
		o.Container = pol.Profile == "container" || pol.Profile == "strict"
	}
	if session {
		o.Container = false
	}
	if !set["strict"] {
		o.Strict = pol.Profile == "strict"
	}
	if !o.Container {
		for _, n := range []string{"v", "volume", "p", "publish", "join", "disk"} {
			if set[n] {
				return nil, fmt.Errorf("-%s needs --container: functions share no folders, ports or networks and keep files only in /tmp", map[bool]string{true: "-" + n, false: n}[len(n) > 1])
			}
		}
		disk, pol.Limits.Disk = "", ""
		if set["strict"] && !o.Strict {
			return nil, errors.New("functions are always strict; for an ordinary container use --container")
		}
		o.Strict = true // functions are always at least this strict
	} else if o.Snapshot {
		return nil, errors.New("--snapshot is for functions, so it cannot be combined with --container")
	} else if o.Code != "" {
		return nil, errors.New("--code is for functions; with --container use -v FOLDER:PATH")
	}
	if !set["net"] && !set["network"] && !set["allow-net"] {
		if o.Net, allow = pol.Network.Mode, pol.Network.Allow; o.Net == "list" {
			o.Net = "" // as with --allow-net alone
		}
	}
	block = append(block, pol.Network.Block...)
	memory, disk, limit = cmp.Or(memory, pol.Limits.Memory), cmp.Or(disk, pol.Limits.Disk), cmp.Or(limit, pol.Limits.Time)
	dns = cmp.Or(dns, pol.Network.DNS, "1.1.1.1")
	o.CPUs, o.PIDs = cmp.Or(o.CPUs, pol.Limits.CPUs), cmp.Or(o.PIDs, pol.Limits.PIDs)
	if !set["kvm"] {
		o.KVM = pol.KVM
	}
	if !set["trace-files"] {
		o.TraceFiles = pol.Trace.Files
	}
	if !set["only-program"] {
		programs = pol.Programs
	}

	// Profile defaults, then whatever was asked for.
	mem, dsk, cpus, pids, wall := int64(1<<30), int64(10<<30), 2.0, int64(1024), time.Duration(0)
	if o.Strict {
		mem, dsk, cpus, pids, wall = 512<<20, 0, 1, 256, 10*time.Second
	}
	if o.Memory, err = size(memory, mem); err != nil {
		return nil, fmt.Errorf("--memory: %w", err)
	}
	if o.Disk, err = size(disk, dsk); err != nil {
		return nil, fmt.Errorf("--disk: %w", err)
	}
	if o.CPUs == 0 {
		o.CPUs = cpus
	}
	if o.PIDs == 0 {
		o.PIDs = pids
	}
	if o.CPUs < 0.01 || o.PIDs < 32 {
		return nil, errors.New("--cpus must be at least 0.01 and --pids at least 32")
	}
	if !o.Container && o.TTY {
		wall = 0 // someone is typing
	}
	switch limit {
	case "":
		o.Time = wall
	case "0", "none":
	default:
		if o.Time, err = time.ParseDuration(limit); err != nil || o.Time < 0 {
			return nil, fmt.Errorf("--time: %q is not a duration such as 30s", limit)
		}
	}
	for _, e := range env {
		if k, _, ok := strings.Cut(e, "="); !ok || k == "" {
			return nil, fmt.Errorf("-e %q: use NAME=VALUE", e) // never copies host values silently
		}
		o.Env = append(o.Env, e)
	}

	o.Kill = map[protocol.Rule]bool{protocol.RulePtrace: true, protocol.RuleLost: true, protocol.RuleProgram: true, protocol.RuleRate: o.Strict, protocol.RuleFull: o.Strict}
	if pol.Kill != nil {
		for _, list := range RuleNames {
			for _, r := range list {
				o.Kill[r] = false
			}
		}
		for _, k := range *pol.Kill {
			o.Kill[RuleNames[k][0]] = true
		}
		o.Kill[protocol.RuleFull] = o.Strict && o.Kill[protocol.RuleLost]
	}
	if (o.JSON || session) && pol.Kill == nil {
		o.Kill[protocol.RuleRate] = false // whoever reads the result is told, and can judge
	}
	for _, k := range rules {
		if RuleNames[k] == nil {
			return nil, fmt.Errorf("--allow %q: use ptrace, lost-events or launch-rate", k)
		}
		for _, r := range RuleNames[k] {
			o.Kill[r] = false
		}
	}
	if o.Name != "" && (!runName.MatchString(o.Name) || state.RunID.MatchString(o.Name)) {
		return nil, fmt.Errorf("--name %q: use letters, digits, dots, dashes and underscores", o.Name)
	}
	for _, j := range join {
		if !runName.MatchString(j) {
			return nil, fmt.Errorf("--join %q: use letters, digits, dots, dashes and underscores", j)
		}
		if j = strings.ToLower(j); !slices.Contains(o.Join, j) {
			o.Join = append(o.Join, j)
		}
	}
	if o.Detached && (o.Stdin || o.TTY) {
		return nil, errors.New("-d runs in the background, so it cannot be combined with -i or -t")
	}
	if o.Snapshot && o.TTY {
		return nil, errors.New("--snapshot cannot be combined with -t")
	}
	if o.JSON && (o.Detached || o.TTY) {
		return nil, errors.New("--json describes a finished run, so it cannot be combined with -d or -t")
	}
	if o.Out != "" {
		if o.Out, err = OutFolder(o.Out); err != nil {
			return nil, err
		}
		o.Work = true
	}
	if o.Work && (o.Container || o.Snapshot) {
		return nil, errors.New("--work and --out are for functions without --snapshot")
	}
	if o.Out != "" && (o.Detached || o.TTY) {
		return nil, errors.New("--out cannot be combined with -d or -t")
	}
	for _, v := range folders {
		f, err := parseFolder(v)
		if err != nil {
			return nil, err
		}
		o.Folders = append(o.Folders, f)
	}
	if o.Strict && o.User != "" {
		return nil, errors.New("functions and --strict always run as nobody; --user is for --container without --strict")
	}
	if name, _, _ := strings.Cut(o.User, ":"); name == "root" || (name != "" && strings.Trim(name, "0") == "") {
		return nil, ErrRoot
	}
	if o.Strict && len(o.Folders) > 0 {
		return nil, errors.New("--strict never shares host folders; leave out -v or --strict")
	}
	if o.Code != "" {
		if o.Code, err = CodeFolder(o.Code); err != nil {
			return nil, err
		}
	}
	for _, p := range ports {
		q, err := parsePort(p)
		if err != nil {
			return nil, err
		}
		o.Ports = append(o.Ports, q)
	}
	for _, p := range programs {
		if !path.IsAbs(p) || path.Clean(p) != p {
			return nil, fmt.Errorf("--only-program %q: use its full path in the image, for example /usr/bin/python3.13", p)
		}
		if !o.Container && (within(p, CodeInside) || o.Work && within(p, protocol.WorkInside)) {
			return nil, fmt.Errorf("--only-program %q: only programs of the image can be listed", p)
		}
		o.Programs = append(o.Programs, p)
	}
	for _, a := range allow {
		d, err := parseDestination(a)
		if err != nil {
			return nil, err
		}
		o.Allow = append(o.Allow, d)
	}
	switch {
	case o.Net == "host":
		return nil, errors.New("--net host is not available: it removes the network isolation")
	case o.Net == "" && len(o.Allow) > 0:
		o.Net = "list"
	case o.Net == "" || o.Net == "none":
		o.Net = "off"
	case o.Net != "off" && o.Net != "internet" && runName.MatchString(o.Net):
		return nil, fmt.Errorf("--net %q: use off or internet; to share a network with other sandboxes use --join %s", o.Net, o.Net)
	case o.Net != "off" && o.Net != "internet":
		return nil, fmt.Errorf("--net %q: use off or internet", o.Net)
	}
	for _, s := range secrets {
		if !secretName.MatchString(s) {
			return nil, fmt.Errorf("--secret %q: use the name of one that was added with box secret add", s)
		}
		for _, e := range o.Env {
			if k, _, _ := strings.Cut(e, "="); k == s {
				return nil, fmt.Errorf("-e %s: this variable is for the secret of the same name", s)
			}
		}
		if !slices.Contains(o.Secrets, s) {
			o.Secrets = append(o.Secrets, s)
		}
	}
	if len(o.Secrets) > 0 && o.Snapshot {
		return nil, errors.New("--secret cannot be combined with --snapshot: each run has its own stand-in")
	}
	if len(o.Secrets) > 0 && o.Net == "off" {
		o.Net = "list" // of nothing but their hosts
	}
	if len(o.Allow) > 0 && o.Net != "list" {
		return nil, errors.New("--allow-net already limits the network, so use it without --net")
	}
	for _, b := range block {
		p, err := netip.ParsePrefix(b)
		if err != nil {
			a, err2 := netip.ParseAddr(b)
			if err2 != nil {
				return nil, fmt.Errorf("--block-net %q: use an address or a range such as 203.0.113.0/24", b)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("--block-net %q: IPv6 is always off", b)
		}
		o.BlockNet = append(o.BlockNet, p.Masked())
	}
	if o.DNS, err = netip.ParseAddrPort(dns); err != nil {
		a, err := netip.ParseAddr(dns)
		if err != nil {
			return nil, fmt.Errorf("--dns %q: use an address such as 1.1.1.1", dns)
		}
		o.DNS = netip.AddrPortFrom(a, 53)
	}
	return o, nil
}

// AllowAlso adds a destination to those that can be reached.
func (o *Options) AllowAlso(s string) error {
	d, err := parseDestination(s)
	if err == nil && !slices.Contains(o.Allow, d) {
		o.Allow = append(o.Allow, d)
	}
	return err
}

func parseDestination(s string) (destination, error) {
	bad := fmt.Errorf("--allow-net %q: use HOST:PORT, for example api.example.com:443", s)
	host, port, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(port, 10, 16)
	if !ok || host == "" || err != nil || n == 0 {
		return destination{}, bad
	}
	d := destination{Port: uint16(n)}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.IsLinkLocalUnicast() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
			return d, fmt.Errorf("--allow-net %q: this address is never reachable from a sandbox", s)
		}
		d.Addr = a
		return d, nil
	}
	d.Name = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, r := range d.Name {
		if !(r == '-' || r == '.' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z') {
			return d, bad
		}
	}
	return d, nil
}

func size(s string, def int64) (int64, error) {
	if s == "" {
		return def, nil
	}
	mult := int64(1)
	t := strings.TrimSuffix(strings.ToLower(s), "b")
	for suffix, m := range map[string]int64{"k": 1 << 10, "m": 1 << 20, "g": 1 << 30} {
		if v, ok := strings.CutSuffix(t, suffix); ok {
			t, mult = v, m
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 || n > (1<<50)/mult || n*mult < 16<<20 {
		return 0, fmt.Errorf("%q is not a size of at least 16m, such as 512m or 2g", s)
	}
	return n * mult, nil
}

// Profile is what the history and lists call this kind of run.
func (o *Options) Profile() string {
	switch {
	case o.Session:
		return "session"
	case o.Layer != "":
		return "build"
	case !o.Container:
		return "function"
	case o.Strict:
		return "strict"
	}
	return "container"
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

var ErrRoot = errors.New("--user: nothing runs as root in box; choose another user")

// Stdout is where the program's output goes.
func (o *Options) Stdout() *os.File { return cmp.Or(o.Capture[0], os.Stdout) }

// Stderr is where the program's errors go.
func (o *Options) Stderr() *os.File { return cmp.Or(o.Capture[1], os.Stderr) }

// HelperErrors is where the watcher and guard complain. In the background there is nobody to read it.
func HelperErrors(o *Options) io.Writer {
	if o.Detached || o.Held { // whoever started a ready sandbox must not have to wait for its end
		return nil
	}
	return os.Stderr
}
