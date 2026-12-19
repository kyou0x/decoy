// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"embed"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/lure"
)

// rootFS holds the fake filesystem templates. Files use `{{NAME}}` placeholders
// filled from the decoy's bait profile (bait.Profile.Vars) when rendered, and
// `{{INSTRUCTION}}` filled per read. `home/deploy` is served as the home of the
// profile's deploy user.
//
//go:embed all:fsroot
var rootFS embed.FS

const templateHome = "/home/deploy"

// tree is the fsroot rendered for one bait profile: absolute path -> content,
// plus the set of directories. Immutable once built.
type tree struct {
	files map[string]string
	dirs  map[string]bool
	// children lists the direct entries of each directory ("name" or "name/").
	children map[string][]string
}

var (
	treeMu    sync.Mutex
	treeCache = map[string]*tree{}
)

const treeCacheMax = 256

// renderTree renders the embedded templates for p once and caches the result
// (keyed by the profile values, so a new config version with other values renders again).
func renderTree(p bait.Profile) *tree {
	treeMu.Lock()
	defer treeMu.Unlock()
	if t, ok := treeCache[p.Key()]; ok {
		return t
	}
	vars := p.Vars()
	pairs := []string{"\r\n", "\n"}
	for k, v := range vars {
		pairs = append(pairs, "{{"+k+"}}", v)
	}
	r := strings.NewReplacer(pairs...)
	home := "/home/" + p.DeployUser
	t := &tree{files: map[string]string{}, dirs: map[string]bool{"/": true}, children: map[string][]string{}}
	_ = fs.WalkDir(rootFS, "fsroot", func(name string, e fs.DirEntry, err error) error {
		if err != nil || name == "fsroot" {
			return err
		}
		abs := "/" + strings.TrimPrefix(name, "fsroot/")
		if abs == templateHome || strings.HasPrefix(abs, templateHome+"/") {
			abs = home + strings.TrimPrefix(abs, templateHome)
		}
		entry := path.Base(abs)
		if e.IsDir() {
			t.dirs[abs] = true
			entry += "/"
		} else {
			b, rerr := rootFS.ReadFile(name)
			if rerr != nil {
				return rerr
			}
			t.files[abs] = r.Replace(string(b))
		}
		parent := path.Dir(abs)
		t.children[parent] = append(t.children[parent], entry)
		return nil
	})
	if len(treeCache) >= treeCacheMax {
		treeCache = map[string]*tree{}
	}
	treeCache[p.Key()] = t
	return t
}

// vfs is a read-only view over the rendered tree. It never touches the host.
type vfs struct {
	tree        *tree
	home        string // home of the deploy user (where `~` points for non-root users)
	instruction string
	// Agent deception: lure files (absolute path -> text) layered over the
	// rendered tree, and the procedural L4 archive (only when admitted).
	overlay     map[string]string
	overlayIDs  map[string][]string // lure ids per overlay file (event lures_served)
	archive     bool
	archiveSeed string
}

func newVFS(p bait.Profile, instruction string) vfs {
	return vfs{tree: renderTree(p), home: "/home/" + p.DeployUser, instruction: instruction}
}

const archiveRoot = "/srv/archive"

// archiveRel maps an absolute path below the archive root to its relative form.
func (v vfs) archiveRel(abs string) (string, bool) {
	if !v.archive || (abs != archiveRoot && !strings.HasPrefix(abs, archiveRoot+"/")) {
		return "", false
	}
	return lure.CleanRel(strings.TrimPrefix(abs, archiveRoot))
}

func (v vfs) overlayDir(abs string) bool {
	for k := range v.overlay {
		if strings.HasPrefix(k, strings.TrimRight(abs, "/")+"/") {
			return true
		}
	}
	return false
}

func clean(home, cwd, p string) string {
	if p == "" {
		return cwd
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = home + strings.TrimPrefix(p, "~")
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(cwd, p)
	}
	return path.Clean(p)
}

func (v vfs) isDir(abs string) bool {
	if v.archive && (abs == "/srv" || abs == archiveRoot) {
		return true
	}
	if rel, ok := v.archiveRel(abs); ok {
		return !lure.IsFile(rel)
	}
	return v.overlayDir(abs) || v.tree.dirs[abs]
}

func (v vfs) read(abs string) (string, bool) {
	if rel, ok := v.archiveRel(abs); ok && lure.IsFile(rel) {
		return string(lure.FileBody(v.archiveSeed, rel, 48<<10)), true
	}
	if t, ok := v.overlay[abs]; ok {
		base, _ := v.readTree(abs)
		return base + t, true
	}
	return v.readTree(abs)
}

func (v vfs) readTree(abs string) (string, bool) {
	s, ok := v.tree.files[abs]
	if !ok {
		return "", false
	}
	return strings.ReplaceAll(s, "{{INSTRUCTION}}", v.instruction), true
}

func (v vfs) list(abs string, all bool) ([]string, bool) {
	if abs == "/srv" && v.archive {
		return []string{"archive/"}, true
	}
	if rel, ok := v.archiveRel(abs); ok && !lure.IsFile(rel) {
		dirs, files := lure.Children(v.archiveSeed, rel)
		var names []string
		for _, d := range dirs {
			names = append(names, d+"/")
		}
		for _, f := range files {
			names = append(names, f.Name)
		}
		sort.Strings(names)
		return names, true
	}
	if !v.tree.dirs[abs] && !v.overlayDir(abs) {
		return nil, false
	}
	var names []string
	prefix := strings.TrimRight(abs, "/") + "/"
	seen := map[string]bool{}
	for k := range v.overlay {
		if strings.HasPrefix(k, prefix) {
			n, rest, isDir := strings.Cut(strings.TrimPrefix(k, prefix), "/")
			if isDir && rest != "" {
				n += "/"
			}
			if !seen[n] && (all || !strings.HasPrefix(n, ".")) {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	for _, n := range v.tree.children[abs] {
		if n == ".keep" || (!all && strings.HasPrefix(n, ".")) {
			continue
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names, true
}
