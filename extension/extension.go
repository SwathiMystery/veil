// Package extension embeds the veil browser extension (MV3, vanilla JS, no build
// step; docs/SPEC.md section 9) so that tests can gate its size, manifest and
// punctuation, and so a server route can later serve it as a download. The
// extension itself runs in the browser; nothing in this package is needed at
// runtime by cmd/veil.
package extension

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"

	"embed"
)

//go:embed manifest.json sw.js content.js shim.js popup.html popup.js popup.css options.html options.js shared icons fonts
var Files embed.FS

// MaxBytes is the size budget of docs/SPEC.md section 9 ("total under 120 KB"),
// read strictly as 120000 bytes so the KiB reading passes as well. It was
// 60 KB until the docs/DESIGN.md restyle: the four PNG icons, the popup and
// the 22 KB Bricolage Grotesque woff2 (fonts/, basic Latin subset) are why
// it grew.
const MaxBytes = 120000

// Manifest is the part of manifest.json the tests and the server care about.
type Manifest struct {
	ManifestVersion         int      `json:"manifest_version"`
	Name                    string   `json:"name"`
	Version                 string   `json:"version"`
	Permissions             []string `json:"permissions"`
	HostPermissions         []string `json:"host_permissions"`
	OptionalHostPermissions []string `json:"optional_host_permissions"`
	Background              struct {
		ServiceWorker string `json:"service_worker"`
	} `json:"background"`
	ContentScripts []ContentScript `json:"content_scripts"`
	Action         struct {
		DefaultPopup string `json:"default_popup"`
	} `json:"action"`
	OptionsPage string                     `json:"options_page"`
	Commands    map[string]json.RawMessage `json:"commands"`
	Icons       map[string]string          `json:"icons"`
}

// ContentScript is one entry of manifest.json content_scripts.
type ContentScript struct {
	Matches   []string `json:"matches"`
	JS        []string `json:"js"`
	RunAt     string   `json:"run_at"`
	AllFrames bool     `json:"all_frames"`
}

// ReadManifest parses the embedded manifest.json.
func ReadManifest() (Manifest, error) {
	var m Manifest
	b, err := Files.ReadFile("manifest.json")
	if err != nil {
		return m, fmt.Errorf("extension: read manifest: %w", err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("extension: parse manifest: %w", err)
	}
	return m, nil
}

// Paths lists every embedded file, sorted.
func Paths() ([]string, error) {
	var out []string
	err := fs.WalkDir(Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("extension: walk: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// TotalBytes is the size of every embedded file added together, the number the
// MaxBytes gate compares against.
func TotalBytes() (int64, error) {
	paths, err := Paths()
	if err != nil {
		return 0, err
	}
	var n int64
	for _, p := range paths {
		st, err := fs.Stat(Files, p)
		if err != nil {
			return 0, fmt.Errorf("extension: stat %s: %w", p, err)
		}
		n += st.Size()
	}
	return n, nil
}
