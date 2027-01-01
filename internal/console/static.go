package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

const maxStatic = 64 << 20 // all files together

// pages holds every exported file in memory, by exact URL path. A request can
// therefore never reach the disk, and a page cannot change after its scripts were hashed.
type pages struct {
	files    map[string]*file
	notFound *file // nil: the JSON error
}

type file struct {
	name, mediaType, etag, policy, caching string
	body                                   []byte
}

// Own list: the system's list differs between machines, and browsers refuse
// scripts and styles with the wrong type.
var mediaTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".json": "application/json", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
	".jpg": "image/jpeg", ".webp": "image/webp", ".ico": "image/x-icon", ".woff2": "font/woff2",
}

func loadPages(ctx context.Context, root fs.FS) (*pages, error) {
	p := &pages{files: map[string]*file{}}
	total := 0
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case name != "." && strings.HasPrefix(d.Name(), "."):
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular(): // also skips links, which could lead out of the folder
			return nil
		}
		f, err := readFile(root, name, maxStatic-total)
		if err != nil {
			return err
		}
		total += len(f.body)
		p.files["/"+name] = f
		if page, ok := strings.CutSuffix(name, ".html"); ok {
			p.files["/"+page] = f // /routes is routes.html
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	index, ok := p.files["/index.html"]
	if !ok {
		return nil, errors.New("there is no index.html")
	}
	p.files["/"] = index
	p.notFound = p.files["/404.html"]
	return p, nil
}

func readFile(root fs.FS, name string, room int) (*file, error) {
	r, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	body, err := io.ReadAll(io.LimitReader(r, int64(room)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > room {
		return nil, fmt.Errorf("the files are larger than %d bytes together", maxStatic)
	}
	sum := sha256.Sum256(body)
	f := &file{
		name: name, body: body, mediaType: mediaTypes[strings.ToLower(path.Ext(name))],
		etag: `"` + base64.RawURLEncoding.EncodeToString(sum[:]) + `"`, caching: "no-cache",
	}
	if f.mediaType == "" {
		f.mediaType = "application/octet-stream"
	}
	if path.Ext(name) == ".html" {
		f.policy = pagePolicy(body)
	}
	if strings.HasPrefix(name, "_next/static/") { // the names hold a hash of the content
		f.caching = "public, max-age=31536000, immutable"
	}
	return f, nil
}

var inlineScript = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`)

// pagePolicy allows our own files and exactly the inline scripts that the export
// put into this page. If the pattern misses one, the browser blocks it.
func pagePolicy(html []byte) string {
	scripts := "'self'"
	seen := map[string]bool{}
	for _, m := range inlineScript.FindAllSubmatch(html, -1) {
		if len(m[1]) == 0 { // loaded with src
			continue
		}
		sum := sha256.Sum256(m[1])
		hash := " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !seen[hash] {
			scripts += hash
		}
		seen[hash] = true
	}
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + scripts,
		"style-src 'self' 'unsafe-inline'", // the chart library sets style attributes, which hashes do not cover
		"img-src 'self'",
		"font-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'self'",
	}, "; ")
}

// page serves the exported files. They hold no data, so they need no session.
func (s *app) page(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		wrongMethod("GET, HEAD")(w, r)
		return
	}
	var f *file
	if s.pages != nil {
		f = s.pages.files[r.URL.Path]
	}
	if f != nil {
		f.headers(w.Header())
		http.ServeContent(w, r, f.name, time.Time{}, bytes.NewReader(f.body))
		return
	}
	if s.pages == nil || s.pages.notFound == nil {
		write(w, errNotFound)
		return
	}
	f = s.pages.notFound
	f.headers(w.Header())
	w.Header().Del("Etag") // it names the page, not this path
	w.WriteHeader(http.StatusNotFound)
	if r.Method == http.MethodGet {
		_, _ = w.Write(f.body)
	}
}

func (f *file) headers(h http.Header) {
	h.Set("Content-Type", f.mediaType)
	h.Set("Cache-Control", f.caching)
	h.Set("Etag", f.etag)
	if f.policy != "" {
		h.Set("Content-Security-Policy", f.policy)
	}
}
