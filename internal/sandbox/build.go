// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/recipe"
	"github.com/DiegoFHG/box/internal/state"
)

// box build makes an image in steps: system, Python and Node.js packages, the project's files, and commands. Each one that
// runs programs does it in a sandbox of its own, like any other, except that it is root inside and may change the image.
// Nothing of it runs on this server. What a step changed becomes a layer of the image, and is kept for the next build.

const (
	buildsDir    = "/var/lib/box/builds"
	buildVersion = "1" // change it when steps are made differently
	saveTime     = 10 * time.Minute
)

// Where each kind of package comes from. Everything else has to be allowed on the command line.
var sources = map[string][]string{
	"system": {"deb.debian.org:80", "deb.debian.org:443", "security.debian.org:80", "security.debian.org:443", "archive.ubuntu.com:80", "archive.ubuntu.com:443",
		"security.ubuntu.com:80", "security.ubuntu.com:443", "dl-cdn.alpinelinux.org:80", "dl-cdn.alpinelinux.org:443"},
	"python": {"pypi.org:443", "files.pythonhosted.org:443"},
	"node":   {"registry.npmjs.org:443"},
}

// Each script finds what is asked for in /code/asked, or the exact versions in /code/exact, and leaves the exact
// versions in /work/out.
var installers = map[string]string{
	"system": `
if command -v apt-get >/dev/null; then
	export DEBIAN_FRONTEND=noninteractive
	list() { dpkg-query -W -f='${binary:Package}=${Version}\n' | sort; }
	list >/tmp/before
	apt-get -qq update
	apt-get -qq install -y --no-install-recommends -o Dpkg::Use-Pty=0 -- $(cat /code/exact 2>/dev/null || cat /code/asked)
	rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/log/apt /var/log/dpkg.log
elif command -v apk >/dev/null; then
	list() { awk '/^P:/ { p = substr($0, 3) } /^V:/ { print p "=" substr($0, 3) }' /lib/apk/db/installed | sort; }
	list >/tmp/before
	apk add --no-cache -- $(cat /code/exact 2>/dev/null || cat /code/asked)
else
	echo "box: this image has neither apt nor apk, so system packages cannot be installed" >&2
	exit 1
fi
list >/tmp/after
grep -vxFf /tmp/before /tmp/after >/work/out/exact || :
`,
	"python": `
command -v python3 >/dev/null && python3 -m pip --version >/dev/null 2>&1 || { echo "box: this image has no pip; use an image such as python:3.13-slim, or add python3-pip to system" >&2; exit 1; }
export PIP_BREAK_SYSTEM_PACKAGES=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_NO_INPUT=1 PIP_PROGRESS_BAR=off
if [ -e /code/exact ]; then
	exec python3 -m pip install --no-deps --require-hashes -r /code/exact
fi
python3 -m pip install --report /tmp/report -r /code/asked
python3 - <<'END'
import json
with open('/work/out/exact', 'w') as out:
    for p in json.load(open('/tmp/report'))['install']:
        info, where = p['metadata'], p['download_info']
        sha = where.get('archive_info', {}).get('hashes', {}).get('sha256')
        if not sha:
            raise SystemExit('box: ' + info['name'] + ' has no fixed version; use a package from an index, or a link to an archive')
        out.write(info['name'] + (' @ ' + where['url'] if p.get('is_direct') else '==' + info['version']) + ' --hash=sha256:' + sha + '\n')
END
`,
	"node": `
command -v npm >/dev/null || { echo "box: this image has no npm; use an image such as node:22-slim, or add npm to system" >&2; exit 1; }
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false npm_config_cache=/tmp/npm
mkdir -p /opt/node && cd /opt/node # npm does not work in /
if [ -e /code/package-lock.json ]; then
	cp /code/package.json /code/package-lock.json .
	npm ci
else
	set --
	while IFS= read -r p; do set -- "$@" "$p"; done </code/asked
	npm install -- "$@"
	cp package-lock.json /work/out/exact
fi
[ -e /node_modules ] || ln -s /opt/node/node_modules /node_modules # Node.js looks there last
`,
}

type builder struct {
	ctx    context.Context
	client *containerd.Client
	o      *options.Options
	name   string
	dir    string // for this build only
	image  containerd.Image
	key    string // stands for everything that went into the image so far
	steps  []string
}

// Build is "box build".
func Build(args []string) (int, error) {
	o, err := options.ParseBuild(args)
	if err != nil {
		return 2, err
	}
	name := o.Name
	if !builtName.MatchString(name) || len(name) > 63 {
		return 2, errors.New("give the image a name in small letters: box build --name NAME FOLDER")
	}
	o.Name = ""
	root, err := os.OpenRoot(o.Image)
	if err != nil {
		return 2, err
	}
	defer root.Close()
	file := cmp.Or(o.Build.File, recipe.FileName)
	r, err := recipe.Read(root, file)
	if err != nil {
		return 2, err
	}
	lock := &recipe.Lock{}
	if !o.Build.Update {
		if lock, err = recipe.ReadLock(root); err != nil {
			return 1, err
		}
	}
	ctx, client, err := connect()
	if err != nil {
		return 125, err
	}
	defer client.Close()
	if err := os.MkdirAll(buildsDir, 0o700); err != nil {
		return 125, err
	}
	dir, done, err := buildFolder()
	if err != nil {
		return 125, err
	}
	defer done()

	b := &builder{name: name, ctx: ctx, client: client, o: o, dir: dir}
	if lock.From != r.From {
		lock = &recipe.Lock{From: r.From}
	}
	if err := b.start(lock); err != nil {
		return 125, err
	}
	for _, s := range []struct {
		what string
		list []string
		part *recipe.Part
	}{{"system", r.System, &lock.System}, {"python", r.Python.List, &lock.Python}, {"node", r.Node, &lock.Node}} {
		if len(s.list) == 0 {
			*s.part = recipe.Part{}
			continue
		}
		if code, err := b.install(s.what, s.list, s.part); err != nil {
			return code, err
		}
	}
	// Now, so that a mistake in what follows does not lose the versions.
	if err := lock.Write(root); err != nil {
		return 125, fmt.Errorf("%s: %w", recipe.LockName, err)
	}
	for _, c := range r.Copy {
		if err := b.copy(root, c, file, recipe.LockName); err != nil {
			return 1, fmt.Errorf("copy %s: %w", c.From, err)
		}
	}
	if len(r.Run) > 0 {
		if code, err := b.run(r); err != nil {
			return code, err
		}
	}
	image, err := addLayer(ctx, client, b.image, builtHere+name+":latest", "", "settings", map[string]string{stepsLabel: strings.Join(b.steps, ",")}, func(c *imagespec.ImageConfig) {
		c.Env = append(slices.DeleteFunc(slices.Clone(c.Env), func(e string) bool {
			k, _, _ := strings.Cut(e, "=")
			_, ok := r.Env[k]
			return ok
		}), r.Variables()...)
		c.WorkingDir = cmp.Or(r.Workdir, c.WorkingDir)
		if len(r.Command) > 0 {
			c.Entrypoint, c.Cmd = nil, r.Command
		}
		setLabel(c, fromLabel, r.From)
	})
	if err != nil {
		return 125, err
	}
	if o.Build.Tar != "" {
		if err := exportImage(ctx, client, image, name, o.Build.Tar); err != nil {
			return 125, fmt.Errorf("--tar: %w", err)
		}
	}
	if err := pruneSteps(ctx, client); err != nil {
		fmt.Fprintln(os.Stderr, "box: could not remove old steps:", err)
	}
	fmt.Printf("%s is ready; use it with: box run %s\n", name, name)
	return 0, nil
}

// buildFolder makes a folder for one build, and removes those of builds that were cut off: theirs are no longer locked.
func buildFolder() (dir string, done func(), err error) {
	unlock, err := state.Lock("builds.lock")
	if err != nil {
		return "", nil, err
	}
	defer unlock()
	old, _ := os.ReadDir(buildsDir)
	for _, e := range old {
		if f, err := os.Open(filepath.Join(buildsDir, e.Name())); err == nil {
			if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
				os.RemoveAll(f.Name())
			}
			f.Close()
		}
	}
	if dir, err = os.MkdirTemp(buildsDir, "new-"); err != nil {
		return "", nil, err
	}
	f, err := os.Open(dir)
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
	}
	return dir, func() { os.RemoveAll(dir); f.Close() }, err
}

func setLabel(c *imagespec.ImageConfig, name, value string) {
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	c.Labels[name] = value
}

// start finds the image to begin with: the very one in the lock, if there is one.
func (b *builder) start(lock *recipe.Lock) (err error) {
	if b.image, err = builtImage(b.ctx, b.client, lock.From); err != nil {
		return err
	}
	if b.image != nil { // made here, so nobody else could get the same one
		lock.Digest = ""
	} else {
		if lock.Digest != "" || !b.o.Build.Update {
			b.image, err = getImage(b.ctx, b.client, lock.From)
			if lock.Digest != "" && (err != nil || b.image.Target().Digest.String() != lock.Digest) {
				name, _, _ := strings.Cut(lock.From, "@")
				b.image, err = getImage(b.ctx, b.client, name+"@"+lock.Digest)
			}
		} else {
			b.image, err = pullImage(b.ctx, b.client, lock.From)
		}
		if err != nil {
			return err
		}
		lock.Digest = b.image.Target().Digest.String()
	}
	b.key = b.image.Target().Digest.String()
	return nil
}

// next is the key of a step after what there is so far.
func (b *builder) next(parts ...any) string {
	j, _ := json.Marshal(append([]any{buildVersion, b.key}, parts...))
	sum := sha256.Sum256(j)
	return hex.EncodeToString(sum[:20])
}

// use takes a step that was made before.
func (b *builder) use(key string) bool {
	image, err := b.client.GetImage(b.ctx, stepsHere+key)
	if err != nil {
		return false
	}
	if ok, err := image.IsUnpacked(b.ctx, ""); err != nil || !ok {
		return false
	}
	b.image, b.key, b.steps = image, key, append(b.steps, key)
	return true
}

func (b *builder) add(key, layer, what string, change func(*imagespec.ImageConfig)) error {
	image, err := addLayer(b.ctx, b.client, b.image, stepsHere+key, layer, what, nil, change)
	if err != nil {
		return err
	}
	b.image, b.key, b.steps = image, key, append(b.steps, key)
	return nil
}

func (b *builder) install(what string, asked []string, part *recipe.Part) (int, error) {
	key := func() string { return b.next(what, part, b.o.Env) }
	files := map[string][]byte{"build.sh": []byte("set -e\n" + installers[what])}
	fits := part.Fits(asked)
	if fits {
		if b.use(key()) {
			return 0, nil
		}
		if what == "node" {
			p, err := recipe.PackageJSON(part.Tree)
			if err != nil {
				return 1, fmt.Errorf("%s: %w", recipe.LockName, err)
			}
			files["package.json"], files["package-lock.json"] = p, part.Tree
		} else {
			files["exact"] = []byte(strings.Join(part.Exact, "\n") + "\n")
		}
	} else {
		files["asked"] = []byte(strings.Join(asked, "\n") + "\n")
	}
	fmt.Fprintf(os.Stderr, "box: installing for %s: %s\n", what, strings.Join(asked, " "))
	step, code, err := b.sandbox(what, files, sources[what], func(o *options.Options) { o.Workdir = "/" })
	if err != nil {
		if fits && code == 1 {
			err = fmt.Errorf("%w. If a version in %s is no longer offered: box build --update", err, recipe.LockName)
		}
		return code, fmt.Errorf("%s: %w", what, err)
	}
	if !fits {
		exact, err := os.ReadFile(filepath.Join(step, "out", "exact"))
		if err != nil {
			return 125, fmt.Errorf("%s: the installer left no list of what it installed", what)
		}
		*part = recipe.Part{Asked: asked, Exact: []string{}}
		switch what {
		case "node":
			if _, err = recipe.PackageJSON(exact); err == nil {
				part.Exact, part.Tree = nil, exact
			}
		case "python":
			part.Exact = append(part.Exact, recipe.Lines(exact)...)
			err = recipe.CheckPython(part.Exact)
		default:
			part.Exact = append(part.Exact, recipe.Lines(exact)...)
			err = recipe.CheckSystem(part.Exact)
		}
		if err != nil {
			return 1, fmt.Errorf("%s: %w", what, err)
		}
	}
	err = b.add(key(), filepath.Join(step, "layer"), what+": "+strings.Join(asked, " "), func(c *imagespec.ImageConfig) {
		had := c.Labels[packagesLabel]
		if had != "" {
			had += "; "
		}
		setLabel(c, packagesLabel, had+what+": "+strings.Join(asked, ", "))
		if what == "node" {
			addPath(c, "/node_modules/.bin")
		}
	})
	if err != nil {
		return 125, err
	}
	return 0, os.RemoveAll(step)
}

func addPath(c *imagespec.ImageConfig, dir string) {
	c.Env = slices.Clone(c.Env)
	for i, e := range c.Env {
		if have, ok := strings.CutPrefix(e, "PATH="); ok {
			if !slices.Contains(strings.Split(have, ":"), dir) {
				c.Env[i] = e + ":" + dir
			}
			return
		}
	}
	c.Env = append(c.Env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"+dir)
}

func (b *builder) copy(root *os.Root, c recipe.Copy, leaveOut ...string) error {
	f, err := os.Create(filepath.Join(b.dir, "copy"))
	if err != nil {
		return err
	}
	sum, err := copyLayer(root, c.From, c.To, f, leaveOut...)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if key := b.next("copy", sum); !b.use(key) {
		return b.add(key, f.Name(), "copy to "+c.To, nil)
	}
	return nil
}

func (b *builder) run(r *recipe.Recipe) (int, error) {
	var allow []string
	for _, d := range b.o.Allow {
		allow = append(allow, d.String())
	}
	key := b.next("run", r.Run, r.Variables(), r.Workdir, b.o.Env, b.o.Net, allow)
	if b.use(key) {
		return 0, nil
	}
	files := map[string][]byte{}
	script := "set -e\n"
	for i, c := range r.Run {
		f := fmt.Sprintf("run%d", i)
		files[f] = []byte("set -e\n" + c + "\n")
		script += fmt.Sprintf("echo 'box: run %d of %d'\nsh /code/%s\n", i+1, len(r.Run), f)
	}
	files["build.sh"] = []byte(script)
	step, code, err := b.sandbox("run", files, nil, func(o *options.Options) {
		o.Workdir, o.Env = cmp.Or(r.Workdir, "/"), append(r.Variables(), o.Env...)
	})
	if err != nil {
		return code, fmt.Errorf("run: %w", err)
	}
	if err := b.add(key, filepath.Join(step, "layer"), "run", nil); err != nil {
		return 125, err
	}
	return 0, os.RemoveAll(step)
}

// sandbox runs build.sh in the image as it is so far. The folder it returns has the layer, and what the script left in /work/out.
func (b *builder) sandbox(what string, files map[string][]byte, reach []string, change func(*options.Options)) (folder string, code int, err error) {
	dir, err := os.MkdirTemp(b.dir, "step-")
	if err != nil {
		return "", 125, err
	}
	o := *b.o
	o.Allow = slices.Clone(o.Allow)
	o.Image, o.Work, o.Out, o.Code = b.image.Name(), true, filepath.Join(dir, "out"), filepath.Join(dir, "code")
	o.Entrypoint, o.Args = "sh", []string{options.CodeInside + "/build.sh"}
	o.Build.Step = "build of " + b.name + ", " + what
	o.Capture[0] = os.Stderr
	if err := errors.Join(os.Mkdir(o.Out, 0o700), os.Mkdir(o.Code, 0o700)); err != nil {
		return "", 125, err
	}
	for n, text := range files {
		if err := os.WriteFile(filepath.Join(o.Code, n), text, 0o600); err != nil {
			return "", 125, err
		}
	}
	if o.Net != "internet" && len(reach) > 0 {
		o.Net = "list"
		for _, d := range reach {
			if err := o.AllowAlso(d); err != nil {
				return "", 125, err
			}
		}
	}
	change(&o)
	o.Layer = filepath.Join(dir, "raw")
	code, err = Run(&o)
	if err != nil {
		return "", 125, err
	}
	if code != 0 {
		hint := ""
		if code == 137 {
			hint = "; give it more memory with --memory, for example 4g"
		}
		return "", 1, fmt.Errorf("it failed with exit code %d%s. What it tried: box trace %s", code, hint, o.ID)
	}
	raw, err := os.Open(o.Layer)
	if err != nil {
		return "", 125, err
	}
	defer raw.Close()
	f, err := os.Create(filepath.Join(dir, "layer"))
	if err != nil {
		return "", 125, err
	}
	if err := errors.Join(cleanLayer(raw, f), f.Close(), os.Remove(o.Layer)); err != nil {
		return "", 1, err
	}
	return dir, 0, nil
}

// saveLayer writes what a sandbox has changed in its image to a file.
func saveLayer(ctx context.Context, id, file string) error {
	ctx, cancel := context.WithTimeout(ctx, saveTime)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(launcherDir, id), "--root", filepath.Join("/run/containerd/runc", namespace),
		"tar", "rootfs-upper", "--file", file, id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("read what the build changed: %w: %s", err, lastLine(string(out)))
	}
	return nil
}
