// Package registry finds the Domain Connect templates that Seamless knows.
// For now they are the templates of the public Templates repository
// (https://github.com/Domain-Connect/Templates).
//
// A [Client] keeps a snapshot of the whole repository in memory and answers
// every lookup from it, so an unknown template costs nothing. Every ten
// minutes it asks GitHub whether the repository changed, and downloads it
// again only when it did. Lookups wait on GitHub only for the first
// download and, once every ten minutes, the one lookup that starts the
// check; meanwhile the others get the snapshot there is.
//
// Finding a template does not mean Seamless can apply it: a template can
// need what a DNS provider does not offer, such as redirects. That is
// decided when it is applied.
package registry

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/grammar"
)

// DefaultURL is the gzipped tar archive of the Templates repository's
// default branch.
const DefaultURL = "https://codeload.github.com/Domain-Connect/Templates/tar.gz/refs/heads/master"

const (
	// DefaultRefresh is how often a Client asks whether the repository
	// changed, by default.
	DefaultRefresh = 10 * time.Minute
	// retry is how long a Client waits after a failed download before it
	// tries again. Meanwhile it answers from the snapshot it has.
	retry = time.Minute
	// maxArchive bounds the compressed archive. It is about 1 MB.
	maxArchive = 32 << 20
	// maxUnpacked bounds the archive's unpacked content. The templates
	// take about 10 MB.
	maxUnpacked = 64 << 20
	// maxTemplate bounds a template file. The largest is a few kilobytes.
	maxTemplate = 256 << 10
	// maxEntries bounds the entries in the archive, directories included.
	// The repository holds about 4,000 files.
	maxEntries = 50000
	// downloadTimeout bounds a download. It takes about a second.
	downloadTimeout = 2 * time.Minute
)

// Errors returned by Template, to be tested with [errors.Is].
var (
	// ErrInvalidInput is returned for a provider or service ID that is
	// not a dc-id, and for a Client that is not configured.
	ErrInvalidInput = errors.New("registry: invalid input")
	// ErrNotFound means the repository has no such template.
	ErrNotFound = errors.New("registry: template not found")
	// ErrInvalidTemplate means the repository has a file for the template
	// that is not valid, or more than one.
	ErrInvalidTemplate = errors.New("registry: invalid template")
	// ErrFetch means the Client has no snapshot yet because the download
	// failed.
	ErrFetch = errors.New("registry: downloading the templates failed")
)

// HTTPClient sends HTTP requests. An *http.Client implements it.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Client finds templates in a snapshot of the Templates repository. HTTP is
// required; the other fields have defaults. A Client is safe for
// concurrent use and must not be copied after first use.
type Client struct {
	// HTTP downloads the archive.
	HTTP HTTPClient
	// URL is the gzipped tar archive of the repository, whose files are
	// in one top directory, as GitHub makes it. It defaults to
	// DefaultURL.
	URL string
	// Refresh is how often the Client asks whether the repository
	// changed. It defaults to DefaultRefresh.
	Refresh time.Duration
	// Now returns the current time. It defaults to time.Now. It must not go
	// backwards: a Client waits for the time it set for the next download.
	Now func() time.Time

	mu      sync.Mutex
	snap    *snapshot
	next    time.Time     // when to download next
	err     error         // why the last download failed; read only while snap is nil
	loading chan struct{} // closed when the running download ends; nil when none runs
}

// snapshot is the repository at one version.
type snapshot struct {
	etag      string
	templates map[string]*template.Template // by key
	invalid   map[string]bool               // keys, and file names in lower case without .json
}

// key returns the key of a template in a snapshot. A dc-id has no "/".
func key(providerID, serviceID string) string {
	return strings.ToLower(providerID) + "/" + strings.ToLower(serviceID)
}

// Template returns the template of service serviceID by provider
// providerID. The IDs are compared without regard to case. The template is
// shared: callers must not change it.
func (c *Client) Template(ctx context.Context, providerID, serviceID string) (*template.Template, error) {
	if c.HTTP == nil {
		return nil, fmt.Errorf("%w: no HTTP client", ErrInvalidInput)
	}

	if !grammar.ID(providerID) || !grammar.ID(serviceID) {
		return nil, fmt.Errorf("%w: %q and %q are not both dc-ids", ErrInvalidInput, providerID, serviceID)
	}

	snap, err := c.snapshot(ctx)
	if err != nil {
		return nil, err
	}

	k, name := key(providerID, serviceID), strings.ToLower(providerID+"."+serviceID)

	// A file with the IDs that is not valid makes them ambiguous, even
	// beside a valid one.
	if snap.invalid[k] {
		return nil, fmt.Errorf("%w: %s", ErrInvalidTemplate, name)
	}

	if t, ok := snap.templates[k]; ok {
		return t, nil
	}

	if snap.invalid[name] {
		return nil, fmt.Errorf("%w: %s", ErrInvalidTemplate, name)
	}

	return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
}

// snapshot returns the current snapshot, starting a download when one is
// due. The caller that starts it waits for it, and so do callers while
// there is no snapshot yet; the others go on with the snapshot there is.
// The download does not end with the caller's context: a caller that stops
// waiting gets the snapshot there is, or ErrFetch without one.
func (c *Client) snapshot(ctx context.Context) (*snapshot, error) {
	c.mu.Lock()

	snap := c.snap
	if c.now().Before(c.next) {
		err := c.err
		c.mu.Unlock()

		if snap == nil {
			return nil, err
		}

		return snap, nil
	}

	done := c.loading

	switch {
	case done == nil:
		done = make(chan struct{})
		c.loading = done

		go c.refresh(context.WithoutCancel(ctx), snap, done)
	case snap != nil:
		c.mu.Unlock()

		return snap, nil
	}

	c.mu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
		if snap != nil {
			return snap, nil
		}

		return nil, fmt.Errorf("%w: %w", ErrFetch, ctx.Err())
	}

	return c.current()
}

// current returns the snapshot, or why there is none.
func (c *Client) current() (*snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.snap == nil {
		return nil, c.err
	}

	return c.snap, nil
}

// refresh downloads the archive when it changed since old, records the
// outcome and closes done.
func (c *Client) refresh(ctx context.Context, old *snapshot, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	snap, err := c.download(ctx, old)

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(done)

	c.loading = nil

	if err != nil {
		c.err = err
		c.next = c.now().Add(retry)

		return
	}

	c.snap = snap
	c.next = c.now().Add(c.refreshInterval())
}

// download returns the snapshot of the archive, or old when it has not
// changed.
func (c *Client) download(ctx context.Context, old *snapshot) (*snapshot, error) {
	url := c.URL
	if url == "" {
		url = DefaultURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetch, err)
	}

	if old != nil && old.etag != "" {
		req.Header.Set("If-None-Match", old.etag)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetch, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotModified && old != nil:
		return old, nil
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: status %d", ErrFetch, resp.StatusCode)
	}

	snap, err := unpack(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetch, err)
	}

	snap.etag = resp.Header.Get("ETag")

	return snap, nil
}

// errArchive is returned for an archive that cannot be read.
var errArchive = errors.New("archive not valid")

// unpack reads the templates in a gzipped tar archive: the files named
// *.json in its top directory. A file that is not a valid template, and
// files with the same IDs, are recorded as invalid by file name and, when
// it can tell, by the IDs inside.
func unpack(r io.Reader) (*snapshot, error) {
	gz, err := gzip.NewReader(&capped{r: r, left: maxArchive})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArchive, err)
	}

	unpacked := &capped{r: gz, left: maxUnpacked}
	tr := tar.NewReader(unpacked)

	snap := &snapshot{templates: map[string]*template.Template{}, invalid: map[string]bool{}}
	files := map[string]string{} // key to file name, to find duplicates

	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// The tar archive ends before the gzip stream: read the rest,
			// so that gzip checks it is whole.
			if _, err := io.Copy(io.Discard, unpacked); err != nil {
				return nil, fmt.Errorf("%w: %w", errArchive, err)
			}

			break
		}

		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: %w", errArchive, err)
		case n >= maxEntries:
			return nil, fmt.Errorf("%w: over %d entries", errArchive, maxEntries)
		}

		dir, file := path.Split(h.Name)
		if h.Typeflag != tar.TypeReg || strings.Count(dir, "/") != 1 || !strings.HasSuffix(file, ".json") {
			continue
		}

		name := strings.ToLower(strings.TrimSuffix(file, ".json"))

		if h.Size > maxTemplate {
			snap.invalid[name] = true

			continue
		}

		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errArchive, err)
		}

		t, err := template.Parse(data, template.Options{})
		if err != nil {
			snap.invalid[name] = true

			if k, ok := ids(data); ok {
				snap.invalid[k] = true
			}

			continue
		}

		k := key(t.ProviderID, t.ServiceID)
		if other, ok := files[k]; ok {
			delete(snap.templates, k)
			snap.invalid[k], snap.invalid[name], snap.invalid[other] = true, true, true

			continue
		}

		files[k] = name
		snap.templates[k] = t
	}

	return snap, nil
}

// ids returns the key of the IDs in a template file that is not valid, if
// it can read them. IDs that are not dc-ids give a key no lookup reaches.
func ids(data []byte) (string, bool) {
	var t struct {
		ProviderID string `json:"providerId"`
		ServiceID  string `json:"serviceId"`
	}

	if json.Unmarshal(data, &t) != nil {
		return "", false
	}

	return key(t.ProviderID, t.ServiceID), true
}

// errTooLarge is returned by a capped reader past its limit.
var errTooLarge = errors.New("archive too large")

// capped reads from r until left bytes are read, then fails.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooLarge
	}

	if int64(len(p)) > c.left {
		p = p[:c.left]
	}

	n, err := c.r.Read(p)
	c.left -= int64(n)

	return n, err
}

func (c *Client) refreshInterval() time.Duration {
	if c.Refresh > 0 {
		return c.Refresh
	}

	return DefaultRefresh
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}

	return time.Now()
}
