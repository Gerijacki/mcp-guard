// Package fetch downloads a published MCP server (npm, PyPI or GitHub) into a directory so
// that it can be scanned before it is installed. Nothing is installed or executed.
//
// Everything downloaded is hostile input: archives are unpacked with size and count limits,
// only regular files and directories are created, and no entry may leave the destination.
package fetch

import (
	"context"
	"crypto/sha1" // #nosec G505 -- old npm releases publish only a SHA-1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Spec names a published package: npm:name[@version], pypi:name[==version] or
// github:owner/repo[@ref].
type Spec struct{ Kind, Name, Version string }

var (
	npmNameRe  = regexp.MustCompile(`^(?:@[A-Za-z0-9~-][\w.~-]*/)?[A-Za-z0-9~_-][\w.~-]*$`)
	pypiNameRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	repoRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$`)
	versionRe  = regexp.MustCompile(`^[\w.+!-]+$`)
	refRe      = regexp.MustCompile(`^[\w.+-]+(?:/[\w.+-]+)*$`)
)

// ParseSpec reports whether s is written as a package (it has a known prefix) and, if so,
// whether it is a valid one.
func ParseSpec(s string) (Spec, bool, error) {
	kind, rest, found := strings.Cut(s, ":")
	if !found || (kind != "npm" && kind != "pypi" && kind != "github") {
		return Spec{}, false, nil
	}
	spec := Spec{Kind: kind, Name: rest}
	nameRe, verRe := npmNameRe, versionRe
	pinned := false // a version separator is present, so a version must follow
	switch kind {
	case "npm":
		if i := strings.LastIndexByte(rest, '@'); i > 0 {
			spec.Name, spec.Version, pinned = rest[:i], rest[i+1:], true
		}
	case "pypi":
		nameRe = pypiNameRe
		sep := "=="
		if !strings.Contains(rest, sep) {
			sep = "@"
		}
		spec.Name, spec.Version, pinned = strings.Cut(rest, sep)
	case "github":
		nameRe, verRe = repoRe, refRe
		spec.Name, spec.Version, pinned = strings.Cut(rest, "@")
	}
	if !nameRe.MatchString(spec.Name) || (pinned && spec.Version == "") || (spec.Version != "" && (!verRe.MatchString(spec.Version) || strings.Contains(spec.Version, ".."))) ||
		strings.HasSuffix(spec.Name, "/..") || strings.HasSuffix(spec.Name, "/.") {
		return Spec{}, true, fmt.Errorf("invalid package %q: use npm:name[@version], pypi:name[==version] or github:owner/repo[@ref]", s)
	}
	return spec, true, nil
}

// Limits bound what one package may cost. Zero fields take the defaults.
type Limits struct {
	Download int64 // bytes of the archive
	Unpacked int64 // bytes of all extracted files
	Files    int   // entries of the archive plus the directories they create
}

var defaultLimits = Limits{Download: 100 << 20, Unpacked: 400 << 20, Files: 50000}

// Client fetches packages. The base URLs are fields so that tests need no network.
type Client struct {
	HTTP              *http.Client
	NPM, PyPI, GitHub string
	Limits            Limits
}

// NewClient returns a client for the public registries.
func NewClient() *Client {
	return &Client{
		HTTP: &http.Client{CheckRedirect: noDowngrade}, NPM: "https://registry.npmjs.org",
		PyPI: "https://pypi.org", GitHub: "https://codeload.github.com",
	}
}

// noDowngrade refuses redirects that leave https: a GitHub archive has no digest to protect it.
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 || (via[0].URL.Scheme == "https" && req.URL.Scheme != "https") {
		return fmt.Errorf("refusing redirect to %s", req.URL.Redacted())
	}
	return nil
}

// Package is a downloaded and unpacked package.
type Package struct {
	Dir   string // directory to scan
	Label string // stable name for reports: npm/@acme/server@1.2.3
	// Published is true for registry artifacts, whose code lives in dist/ and build/.
	Published bool
	// Warnings say what of the release was not scanned as published.
	Warnings []string
}

type artifact struct {
	url, version string
	zip          bool
	newHash      func() hash.Hash // nil when the registry publishes no digest
	digest       []byte
	base         string // the registry that announced url
	note         string // what else the release holds
}

// Fetch downloads spec, verifies its digest and unpacks it under dest.
func (c *Client) Fetch(ctx context.Context, spec Spec, dest string) (Package, error) {
	limits := c.Limits
	if limits.Download <= 0 {
		limits.Download = defaultLimits.Download
	}
	if limits.Unpacked <= 0 {
		limits.Unpacked = defaultLimits.Unpacked
	}
	if limits.Files <= 0 {
		limits.Files = defaultLimits.Files
	}
	art, err := c.resolve(ctx, spec)
	if err != nil {
		return Package{}, fmt.Errorf("%s:%s: %w", spec.Kind, spec.Name, err)
	}
	archive := filepath.Join(dest, "archive")
	if err := c.download(ctx, art, archive, limits.Download); err != nil {
		return Package{}, fmt.Errorf("%s:%s: %w", spec.Kind, spec.Name, err)
	}
	root := filepath.Join(dest, "package")
	if err := os.Mkdir(root, 0o700); err != nil {
		return Package{}, err
	}
	unpack := untar
	if art.zip {
		unpack = unzip
	}
	out := &sink{ctx: ctx, root: root, limits: limits}
	if err := unpack(archive, out); err != nil {
		return Package{}, fmt.Errorf("%s:%s: %w", spec.Kind, spec.Name, err)
	}
	if err := os.Remove(archive); err != nil {
		return Package{}, err
	}
	warnings := out.warnings()
	if art.note != "" {
		warnings = append(warnings, art.note)
	}
	return Package{
		Dir:       root,
		Label:     spec.Kind + "/" + spec.Name + "@" + art.version,
		Published: spec.Kind != "github",
		Warnings:  warnings,
	}, nil
}

func (c *Client) resolve(ctx context.Context, spec Spec) (artifact, error) {
	switch spec.Kind {
	case "npm":
		version := spec.Version
		if version == "" {
			version = "latest"
		}
		var m struct {
			Version string `json:"version"`
			Dist    struct {
				Tarball, Integrity, Shasum string
			} `json:"dist"`
		}
		if err := c.getJSON(ctx, c.NPM+"/"+spec.Name+"/"+url.PathEscape(version), &m); err != nil {
			return artifact{}, err
		}
		art := artifact{url: m.Dist.Tarball, version: m.Version, base: c.NPM}
		if b64, ok := strings.CutPrefix(m.Dist.Integrity, "sha512-"); ok {
			sum, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return artifact{}, fmt.Errorf("integrity: %w", err)
			}
			art.newHash, art.digest = sha512.New, sum
		} else if sum, err := hex.DecodeString(m.Dist.Shasum); err == nil && len(sum) == sha1.Size {
			art.newHash, art.digest = sha1.New, sum
		} else {
			return artifact{}, errors.New("the registry publishes no integrity digest for this version")
		}
		return art, nil
	case "pypi":
		path := "/pypi/" + spec.Name
		if spec.Version != "" {
			path += "/" + url.PathEscape(spec.Version)
		}
		var m struct {
			Info struct{ Version string } `json:"info"`
			URLs []struct {
				PackageType, Filename, URL string
				Digests                    struct{ SHA256 string }
			} `json:"urls"`
		}
		if err := c.getJSON(ctx, c.PyPI+path+"/json", &m); err != nil {
			return artifact{}, err
		}
		// The wheel is what gets installed; the source distribution is the fallback.
		best := -1
		for i, u := range m.URLs {
			switch {
			case u.PackageType == "bdist_wheel" && (best < 0 || m.URLs[best].PackageType != "bdist_wheel" || strings.HasSuffix(u.Filename, "-none-any.whl")):
				best = i
			case u.PackageType == "sdist" && best < 0 && strings.HasSuffix(u.Filename, ".tar.gz"):
				best = i
			}
		}
		if best < 0 {
			return artifact{}, errors.New("no wheel or .tar.gz source distribution for this version")
		}
		u := m.URLs[best]
		sum, err := hex.DecodeString(u.Digests.SHA256)
		if err != nil || len(sum) != sha256.Size {
			return artifact{}, errors.New("the registry publishes no integrity digest for this file")
		}
		art := artifact{url: u.URL, version: m.Info.Version, zip: u.PackageType == "bdist_wheel", newHash: sha256.New, digest: sum, base: c.PyPI}
		if others := len(m.URLs) - 1; others > 0 {
			art.note = fmt.Sprintf("only %q was scanned; other files of this release, not scanned, may differ (%d)", u.Filename, others)
		}
		return art, nil
	default:
		ref := spec.Version
		if ref == "" {
			ref = "HEAD"
		}
		return artifact{url: c.GitHub + "/" + spec.Name + "/tar.gz/" + ref, version: ref, base: c.GitHub}, nil
	}
}

func (c *Client) get(ctx context.Context, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mcp-guard")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	return resp.Body, nil
}

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	body, err := c.get(ctx, u)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(io.LimitReader(body, 32<<20)).Decode(v)
}

func (c *Client) download(ctx context.Context, art artifact, path string, limit int64) error {
	// The artifact URL comes from registry metadata: keep it on the registry's scheme.
	if strings.HasPrefix(art.base, "https://") && !strings.HasPrefix(art.url, "https://") {
		return fmt.Errorf("refusing to download from %q: not https", art.url)
	}
	body, err := c.get(ctx, art.url)
	if err != nil {
		return err
	}
	defer body.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	var w io.Writer = out
	var h hash.Hash
	if art.newHash != nil {
		h = art.newHash()
		w = io.MultiWriter(out, h)
	}
	n, err := io.Copy(w, io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("download is larger than %d bytes", limit)
	}
	if h != nil && string(h.Sum(nil)) != string(art.digest) {
		return errors.New("integrity check failed: the download does not match the digest published by the registry")
	}
	return out.Close()
}
