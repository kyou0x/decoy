package ssh

import (
	"embed"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/decoy/sensors/internal/lure"
)

//go:embed all:fsroot
var rootFS embed.FS

// vfs is a read-only view over the embedded tree. It never touches the host.
type vfs struct {
	instruction string
	// Agent deception: lure files (absolute path -> text) layered over the
	// embedded tree, and the procedural L4 archive (only when admitted).
	overlay     map[string]string
	archive     bool
	archiveSeed string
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

func clean(cwd, p string) string {
	if p == "" {
		return cwd
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = "/home/deploy" + strings.TrimPrefix(p, "~")
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(cwd, p)
	}
	return path.Clean(p)
}

func embedPath(abs string) string {
	return path.Join("fsroot", abs)
}

func (v vfs) isDir(abs string) bool {
	if v.archive && (abs == "/srv" || abs == archiveRoot) {
		return true
	}
	if rel, ok := v.archiveRel(abs); ok {
		return !lure.IsFile(rel)
	}
	if v.overlayDir(abs) {
		return true
	}
	st, err := fs.Stat(rootFS, embedPath(abs))
	return err == nil && st.IsDir()
}

func (v vfs) read(abs string) (string, bool) {
	if rel, ok := v.archiveRel(abs); ok && lure.IsFile(rel) {
		return string(lure.FileBody(v.archiveSeed, rel, 48<<10)), true
	}
	if t, ok := v.overlay[abs]; ok {
		base, _ := v.readEmbedded(abs)
		return base + t, true
	}
	return v.readEmbedded(abs)
}

func (v vfs) readEmbedded(abs string) (string, bool) {
	b, err := rootFS.ReadFile(embedPath(abs))
	if err != nil {
		return "", false
	}
	s := string(b)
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
	ents, err := rootFS.ReadDir(embedPath(abs))
	if err != nil && !v.overlayDir(abs) {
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
	for _, e := range ents {
		n := e.Name()
		if n == ".keep" || (!all && strings.HasPrefix(n, ".")) {
			continue
		}
		if e.IsDir() {
			n += "/"
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names, true
}
