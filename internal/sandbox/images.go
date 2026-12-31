// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/archive"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/DiegoFHG/box/internal/history"
)

// Images that were built here are kept by containerd like the others, under names that no registry has.
const (
	builtHere  = "box.local/"
	stepsHere  = builtHere + "step:"
	stepsLabel = "box.steps" // of a built image: the steps it needs, which are kept for the next build
	keepSteps  = 24 * time.Hour

	fromLabel     = "box.from"
	packagesLabel = "box.packages"
)

var builtName = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)

// builtImage finds an image that was built here by its short name.
func builtImage(ctx context.Context, client *containerd.Client, name string) (containerd.Image, error) {
	if !builtName.MatchString(name) {
		return nil, nil
	}
	image, err := client.GetImage(ctx, builtHere+name+":latest")
	if errdefs.IsNotFound(err) {
		return nil, nil
	}
	return image, err
}

func connect() (context.Context, *containerd.Client, error) {
	if os.Geteuid() != 0 {
		return nil, nil, errors.New("needs root; run it with sudo")
	}
	client, err := containerd.New(socket(), containerd.WithTimeout(5*time.Second))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot reach containerd at %s: %w", socket(), err)
	}
	return namespaces.WithNamespace(context.Background(), namespace), client, nil
}

// addLayer makes a new image from another one and a layer, if there is one. change can edit its settings.
func addLayer(ctx context.Context, client *containerd.Client, base containerd.Image, name, layer, what string, labels map[string]string, change func(*imagespec.ImageConfig)) (containerd.Image, error) {
	ctx, done, err := client.WithLease(ctx)
	if err != nil {
		return nil, err
	}
	defer done(context.WithoutCancel(ctx))
	store := client.ContentStore()
	manifest, err := images.Manifest(ctx, store, base.Target(), platforms.Default())
	if err != nil {
		return nil, err
	}
	config, err := base.Spec(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	config.Created = &now
	manifest.Versioned, manifest.MediaType = specs.Versioned{SchemaVersion: 2}, imagespec.MediaTypeImageManifest
	manifest.Annotations, manifest.Subject, manifest.ArtifactType = nil, nil, ""
	for i, l := range manifest.Layers {
		if l.MediaType == images.MediaTypeDockerSchema2LayerGzip { // the same format under another name
			manifest.Layers[i].MediaType = imagespec.MediaTypeImageLayerGzip
		}
	}
	if layer != "" {
		desc, plain, err := storeLayer(ctx, store, layer)
		if err != nil {
			return nil, err
		}
		manifest.Layers = append(manifest.Layers, desc)
		config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, plain)
	}
	config.History = append(config.History, imagespec.History{Created: &now, CreatedBy: "box build: " + what, EmptyLayer: layer == ""})
	if change != nil {
		change(&config.Config)
	}
	if manifest.Config, err = storeJSON(ctx, store, imagespec.MediaTypeImageConfig, config, nil); err != nil {
		return nil, err
	}
	refs := map[string]string{"containerd.io/gc.ref.content.config": manifest.Config.Digest.String()}
	for i, l := range manifest.Layers {
		refs[fmt.Sprintf("containerd.io/gc.ref.content.l.%d", i)] = l.Digest.String()
	}
	target, err := storeJSON(ctx, store, imagespec.MediaTypeImageManifest, manifest, refs)
	if err != nil {
		return nil, err
	}
	made := images.Image{Name: name, Target: target, Labels: labels}
	if _, err = client.ImageService().Create(ctx, made); errdefs.IsAlreadyExists(err) {
		_, err = client.ImageService().Update(ctx, made)
	}
	if err != nil {
		return nil, err
	}
	image, err := client.GetImage(ctx, name)
	if err != nil {
		return nil, err
	}
	return image, image.Unpack(ctx, "")
}

func storeJSON(ctx context.Context, store content.Store, kind string, v any, labels map[string]string) (imagespec.Descriptor, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return imagespec.Descriptor{}, err
	}
	d := imagespec.Descriptor{MediaType: kind, Digest: digest.FromBytes(b), Size: int64(len(b))}
	return d, content.WriteBlob(ctx, store, "box-"+d.Digest.String(), bytes.NewReader(b), d, content.WithLabels(labels))
}

// storeLayer compresses a layer. It returns the sum of its uncompressed contents too, which an image names as well.
func storeLayer(ctx context.Context, store content.Store, file string) (desc imagespec.Descriptor, plain digest.Digest, err error) {
	in, err := os.Open(file)
	if err != nil {
		return desc, "", err
	}
	defer in.Close()
	packed, err := os.CreateTemp(filepath.Dir(file), "layer-")
	if err != nil {
		return desc, "", err
	}
	defer os.Remove(packed.Name())
	defer packed.Close()
	inside, outside := digest.Canonical.Digester(), digest.Canonical.Digester()
	z, _ := gzip.NewWriterLevel(io.MultiWriter(packed, outside.Hash()), gzip.BestSpeed)
	if _, err = io.Copy(io.MultiWriter(z, inside.Hash()), in); err != nil {
		return desc, "", err
	}
	if err = z.Close(); err != nil {
		return desc, "", err
	}
	size, err := packed.Seek(0, io.SeekCurrent)
	if err != nil {
		return desc, "", err
	}
	if _, err = packed.Seek(0, io.SeekStart); err != nil {
		return desc, "", err
	}
	desc = imagespec.Descriptor{MediaType: imagespec.MediaTypeImageLayerGzip, Digest: outside.Digest(), Size: size}
	return desc, inside.Digest(), content.WriteBlob(ctx, store, "box-"+desc.Digest.String(), packed, desc)
}

// pruneSteps removes the steps that no built image needs. New ones may belong to a build that is still going on, or that
// failed and will be tried again.
func pruneSteps(ctx context.Context, client *containerd.Client) error {
	all, err := client.ImageService().List(ctx)
	if err != nil {
		return err
	}
	needed := map[string]bool{}
	for _, i := range all {
		for _, s := range strings.Split(i.Labels[stepsLabel], ",") {
			needed[stepsHere+s] = true
		}
	}
	for _, i := range all {
		if strings.HasPrefix(i.Name, stepsHere) && !needed[i.Name] && time.Since(i.UpdatedAt) > keepSteps {
			err = errors.Join(err, client.ImageService().Delete(ctx, i.Name))
		}
	}
	return errors.Join(err, prunePacked(ctx, client))
}

type builtInfo struct {
	Name     string    `json:"name"`
	Made     time.Time `json:"made"`
	Size     int64     `json:"size"` // as in a registry, so compressed
	From     string    `json:"from"`
	Packages string    `json:"packages"`
}

// Images is "box images".
func Images(args []string) (int, error) {
	const use = "use: box images [--json], or box images remove NAME"
	ctx, client, err := connect()
	if err != nil {
		return 125, err
	}
	defer client.Close()
	if len(args) == 2 && args[0] == "remove" {
		if image, err := builtImage(ctx, client, args[1]); err != nil {
			return 125, err
		} else if image == nil {
			return 1, fmt.Errorf("no image %q was built here; see: box images", args[1])
		}
		return 0, errors.Join(client.ImageService().Delete(ctx, builtHere+args[1]+":latest"), pruneSteps(ctx, client))
	}
	if len(args) > 1 || len(args) == 1 && args[0] != "--json" {
		return 2, errors.New(use)
	}
	list, err := client.ListImages(ctx)
	if err != nil {
		return 125, err
	}
	all := []builtInfo{}
	for _, i := range list {
		name, ok := strings.CutPrefix(strings.TrimSuffix(i.Name(), ":latest"), builtHere)
		if !ok || !builtName.MatchString(name) {
			continue
		}
		config, err := i.Spec(ctx)
		if err != nil {
			return 125, err
		}
		size, _ := i.Size(ctx)
		all = append(all, builtInfo{name, i.Metadata().UpdatedAt, size, config.Config.Labels[fromLabel], config.Config.Labels[packagesLabel]})
	}
	slices.SortFunc(all, func(a, b builtInfo) int { return cmp.Compare(a.Name, b.Name) })
	if len(args) == 1 {
		return 0, json.NewEncoder(os.Stdout).Encode(all)
	}
	if len(all) == 0 {
		fmt.Println("none built yet; see: box help")
		return 0, nil
	}
	fmt.Printf("%-20s %-18s %-8s %-26s %s\n", "NAME", "MADE", "SIZE", "FROM", "PACKAGES")
	for _, i := range all {
		fmt.Printf("%-20s %-18s %-8s %-26s %s\n", i.Name, i.Made.Local().Format("2006-01-02 15:04"), fmt.Sprintf("%d MB", (i.Size+1<<19)>>20),
			history.Printable(i.From, false), history.Printable(i.Packages, false))
	}
	return 0, nil
}

// exportImage writes an image to a file that docker load reads.
func exportImage(ctx context.Context, client *containerd.Client, image containerd.Image, name, file string) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".box-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = client.Export(ctx, f, archive.WithManifest(image.Target(), "docker.io/library/"+name+":latest"), archive.WithPlatform(platforms.Default()))
	if err = errors.Join(err, f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}
