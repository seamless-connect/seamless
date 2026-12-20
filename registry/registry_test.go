package registry_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.seamlessconnect.org/seamless/registry"
)

const archiveURL = "https://archive.example/templates.tar.gz"

const hosting = `{
	"providerId": "Provider.Example",
	"providerName": "Example Provider",
	"serviceId": "hosting",
	"serviceName": "Hosting",
	"records": [{"type": "A", "host": "@", "pointsTo": "%ip%", "ttl": 3600}]
}`

// tmpl returns a valid template for the IDs, with a TTL to tell versions
// apart.
func tmpl(providerID, serviceID string, ttl int) string {
	return `{"providerId":"` + providerID + `","providerName":"P","serviceId":"` + serviceID +
		`","serviceName":"S","records":[{"type":"A","host":"@","pointsTo":"192.0.2.1","ttl":` + strconv.Itoa(ttl) + `}]}`
}

// entry is a file of an archive. A typeflag of 0 means a regular file.
type entry struct {
	name     string
	body     string
	typeflag byte
}

// archive returns a gzipped tar archive of files in the top directory
// Templates-master, as GitHub makes it.
func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	if err := tw.WriteHeader(&tar.Header{Name: "Templates-master/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}

	for _, e := range entries {
		h := &tar.Header{Name: "Templates-master/" + e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.body))}
		if e.typeflag == 0 {
			h.Typeflag = tar.TypeReg
		} else {
			h.Size = 0
			h.Linkname = "hosting.json"
		}

		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}

		if h.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// server serves one archive with an ETag and honors If-None-Match. It
// counts the requests and records the If-None-Match header of each.
type server struct {
	t       *testing.T
	mu      sync.Mutex
	body    []byte
	etag    string
	status  int           // answer with this status instead, when set
	err     error         // fail with this error instead, when set
	block   chan struct{} // when set, wait for it to close before answering
	waiting int           // requests that waited on block
	matches []string
}

func (s *server) Do(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.String() != archiveURL {
		s.t.Errorf("request %s %s", req.Method, req.URL)
	}

	s.mu.Lock()
	block := s.block
	if block != nil {
		s.waiting++
	}
	s.mu.Unlock()

	if block != nil {
		// Like a real client, give up when the request is canceled.
		select {
		case <-block:
		case <-req.Context().Done():
		}

		if err := req.Context().Err(); err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if m, sent := req.Header["If-None-Match"]; sent && strings.Join(m, "") == "" {
		s.t.Error("sent an empty If-None-Match")
	}

	s.matches = append(s.matches, req.Header.Get("If-None-Match"))

	switch {
	case s.err != nil:
		return nil, s.err
	case s.status != 0:
		// With the archive, so that only the status can fail it.
		return &http.Response{StatusCode: s.status, Body: io.NopCloser(bytes.NewReader(s.body)), Request: req}, nil
	case s.etag != "" && req.Header.Get("If-None-Match") == s.etag:
		return &http.Response{StatusCode: http.StatusNotModified, Header: http.Header{"Etag": {s.etag}}, Body: http.NoBody, Request: req}, nil
	}

	h := http.Header{}
	if s.etag != "" {
		h.Set("ETag", s.etag)
	}

	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(s.body)), Request: req}, nil
}

func (s *server) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.matches...)
}

func (s *server) set(f func(s *server)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f(s)
}

// clock is a time that tests move forward.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

func setup(t *testing.T, body []byte) (*registry.Client, *server, *clock) {
	t.Helper()

	s := &server{t: t, body: body, etag: `"v1"`}
	c := &clock{now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}

	return &registry.Client{HTTP: s, URL: archiveURL, Now: c.Now}, s, c
}

// ttl returns the TTL of the first record of the template for the IDs.
func ttl(t *testing.T, r *registry.Client, providerID, serviceID string) string {
	t.Helper()

	tm, err := r.Template(t.Context(), providerID, serviceID)
	if err != nil {
		t.Fatalf("%s/%s: %v", providerID, serviceID, err)
	}

	return tm.Records[0].TTL
}

func TestTemplate(t *testing.T) {
	r, s, _ := setup(t, archive(t,
		entry{name: "provider.example.hosting.json", body: hosting},
		entry{name: "named-otherwise.json", body: tmpl("other.example", "mail", 300)},
	))

	for _, ids := range [][2]string{{"provider.example", "hosting"}, {"PROVIDER.example", "Hosting"}} {
		tm, err := r.Template(t.Context(), ids[0], ids[1])
		if err != nil {
			t.Fatal(err)
		}

		if tm.ProviderID != "Provider.Example" || tm.ServiceID != "hosting" || len(tm.Records) != 1 {
			t.Errorf("%v: got %+v", ids, tm)
		}
	}

	if got := ttl(t, r, "other.example", "mail"); got != "300" {
		t.Errorf("a template is found by its IDs, not its file name: TTL %s", got)
	}

	if n := len(s.requests()); n != 1 {
		t.Errorf("downloaded %d times; want once", n)
	}
}

func TestNotFound(t *testing.T) {
	r, _, _ := setup(t, archive(t,
		entry{name: "vendor.example.mail.json", body: tmpl("vendor.example", "mail", 300)},
		entry{name: "sub/nested.example.svc.json", body: tmpl("nested.example", "svc", 300)},
		entry{name: "notjson.example.svc.txt", body: tmpl("notjson.example", "svc", 300)},
		entry{name: "link.example.svc.json", typeflag: tar.TypeSymlink},
	))

	for _, ids := range [][2]string{
		{"vendor", "example.mail"},
		{"vendor.example.mail", "x"},
		{"nested.example", "svc"},
		{"notjson.example", "svc"},
		{"link.example", "svc"},
		{"missing.example", "svc"},
	} {
		tm, err := r.Template(t.Context(), ids[0], ids[1])
		if !errors.Is(err, registry.ErrNotFound) || tm != nil {
			t.Errorf("%v: got %v, %v; want ErrNotFound", ids, tm, err)
		}

		if err != nil && !strings.HasPrefix(err.Error(), "registry: ") {
			t.Errorf("error %q does not start with the package name", err)
		}
	}
}

func TestInvalidTemplates(t *testing.T) {
	r, _, _ := setup(t, archive(t,
		entry{name: "broken.example.svc.json", body: "{"},
		entry{name: "Mixed.Example.Svc.json", body: `{"providerId":"mixed.example"}`},
		entry{name: "big.example.svc.json", body: tmpl("big.example", "svc", 300) + strings.Repeat(" ", 256<<10)},
		entry{name: "dup.example.svc.json", body: tmpl("dup.example", "svc", 300)},
		entry{name: "dup-copy.json", body: tmpl("DUP.example", "SVC", 600)},
		entry{name: "dup-third.json", body: tmpl("dup.example", "svc", 900)},
		entry{name: "first.json", body: tmpl("twice.example", "svc", 300)},
		entry{name: "second.json", body: tmpl("twice.example", "svc", 600)},
		entry{name: "alpha.json", body: tmpl("masked.example", "svc", 300)},
		entry{name: "beta.json", body: `{"providerId":"masked.example","serviceId":"svc"}`},
		entry{name: "renamed.json", body: `{"providerId":"named.example","serviceId":"svc"}`},
		entry{name: "fits.example.svc.json", body: tmpl("fits.example", "svc", 300) + strings.Repeat(" ", 256<<10-len(tmpl("fits.example", "svc", 300)))},
	))

	for _, ids := range [][2]string{{"broken.example", "svc"}, {"Broken.Example", "SVC"}, {"mixed.example", "svc"}, {"big.example", "svc"}, {"dup.example", "svc"}, {"twice.example", "svc"}, {"named.example", "SVC"}, {"masked.example", "svc"}} {
		tm, err := r.Template(t.Context(), ids[0], ids[1])
		if !errors.Is(err, registry.ErrInvalidTemplate) || tm != nil {
			t.Errorf("%v: got %v, %v; want ErrInvalidTemplate", ids, tm, err)
		}
	}

	if got := ttl(t, r, "fits.example", "svc"); got != "300" {
		t.Errorf("a template of exactly 256 KiB: TTL %s", got)
	}
}

func TestRefresh(t *testing.T) {
	r, s, c := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 100)}))
	r.Refresh = 5 * time.Minute

	if got := ttl(t, r, "provider.example", "hosting"); got != "100" {
		t.Fatalf("TTL %s", got)
	}

	c.advance(5*time.Minute - time.Second)
	ttl(t, r, "provider.example", "hosting")

	if got := s.requests(); len(got) != 1 || got[0] != "" {
		t.Fatalf("requests %q; want one, unconditional", got)
	}

	// Unchanged: the conditional request gets 304 and the snapshot stays.
	c.advance(time.Second)

	if got := ttl(t, r, "provider.example", "hosting"); got != "100" {
		t.Errorf("after 304: TTL %s", got)
	}

	if got := s.requests(); len(got) != 2 || got[1] != `"v1"` {
		t.Fatalf("requests %q; want a second one with If-None-Match", got)
	}

	// Changed: the next check downloads the new archive.
	s.set(func(s *server) {
		s.body = archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 200)})
		s.etag = `"v2"`
	})

	c.advance(4 * time.Minute)
	ttl(t, r, "provider.example", "hosting")

	if n := len(s.requests()); n != 2 {
		t.Errorf("checked again 4 minutes after a 304")
	}

	c.advance(time.Minute)

	if got := ttl(t, r, "provider.example", "hosting"); got != "200" {
		t.Errorf("after the change: TTL %s", got)
	}

	if got := s.requests(); len(got) != 3 || got[2] != `"v1"` {
		t.Errorf("requests %q", got)
	}

	c.advance(5 * time.Minute)
	ttl(t, r, "provider.example", "hosting")

	if got := s.requests(); len(got) != 4 || got[3] != `"v2"` {
		t.Errorf("requests %q; want the new ETag", got)
	}
}

func TestNoETag(t *testing.T) {
	r, s, c := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: hosting}))
	s.etag = ""

	ttl(t, r, "provider.example", "hosting")
	c.advance(registry.DefaultRefresh - time.Second)
	ttl(t, r, "provider.example", "hosting")
	c.advance(time.Second)
	ttl(t, r, "provider.example", "hosting")

	if got := s.requests(); len(got) != 2 || got[0] != "" || got[1] != "" {
		t.Errorf("requests %q; want two without If-None-Match, DefaultRefresh apart", got)
	}
}

func TestFirstDownloadFails(t *testing.T) {
	good := archive(t, entry{name: "provider.example.hosting.json", body: hosting})

	for name, fail := range map[string]func(s *server){
		"unreachable":  func(s *server) { s.err = errors.New("connection refused") },
		"server error": func(s *server) { s.status = http.StatusInternalServerError },
		"rate limited": func(s *server) { s.status = http.StatusTooManyRequests },
		"not found":    func(s *server) { s.status = http.StatusNotFound },
		"304 first":    func(s *server) { s.status = http.StatusNotModified },
		"not gzip":     func(s *server) { s.body = []byte("<html>") },
		"not tar": func(s *server) {
			s.body = gzipped(t, []byte("not a tar archive at all, but long enough to read a header from it............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................"))
		},
		"truncated":       func(s *server) { s.body = good[:len(good)/2] },
		"no gzip trailer": func(s *server) { s.body = good[:len(good)-8] },
		"bad checksum": func(s *server) {
			s.body = bytes.Clone(good)
			s.body[len(s.body)-8] ^= 0xff
		},
		"data after gzip": func(s *server) { s.body = append(bytes.Clone(good), "trailing data"...) },
		"too many files":  func(s *server) { s.body = manyFiles(t, 50000) },
		"too large":       func(s *server) { s.body = big(t, gzip.NoCompression, 32<<20, true) },
		"unpacks too big": func(s *server) { s.body = big(t, gzip.BestSpeed, 64<<20, false) },
	} {
		t.Run(name, func(t *testing.T) {
			r, s, c := setup(t, good)
			s.set(fail)

			for range 2 {
				tm, err := r.Template(t.Context(), "provider.example", "hosting")
				if !errors.Is(err, registry.ErrFetch) || tm != nil {
					t.Fatalf("got %v, %v; want ErrFetch", tm, err)
				}

				if !strings.HasPrefix(err.Error(), "registry: ") {
					t.Errorf("error %q does not start with the package name", err)
				}
			}

			if n := len(s.requests()); n != 1 {
				t.Errorf("tried %d times within the minute; want once", n)
			}

			s.set(func(s *server) { s.err, s.status, s.body = nil, 0, good })
			c.advance(time.Minute - time.Second)

			if _, err := r.Template(t.Context(), "provider.example", "hosting"); !errors.Is(err, registry.ErrFetch) {
				t.Errorf("before the minute is up: %v", err)
			}

			c.advance(time.Second)
			ttl(t, r, "provider.example", "hosting")
		})
	}
}

func TestManyFilesFit(t *testing.T) {
	// 49,999 files and the top directory.
	r, _, _ := setup(t, manyFiles(t, 49999))

	if _, err := r.Template(t.Context(), "f0.example", "svc"); err != nil {
		t.Errorf("50,000 entries: %v", err)
	}
}

func TestLargeArchivesFit(t *testing.T) {
	for name, body := range map[string][]byte{
		"31 MiB download": big(t, gzip.NoCompression, 31<<20, true),
		"63 MiB unpacked": big(t, gzip.BestSpeed, 63<<20, false),
	} {
		r, _, _ := setup(t, body)

		if _, err := r.Template(t.Context(), "provider.example", "hosting"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRefreshFails(t *testing.T) {
	r, s, c := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 100)}))

	ttl(t, r, "provider.example", "hosting")
	s.set(func(s *server) { s.status = http.StatusBadGateway })
	c.advance(registry.DefaultRefresh)

	if got := ttl(t, r, "provider.example", "hosting"); got != "100" {
		t.Errorf("after a failed refresh: TTL %s; want the old snapshot", got)
	}

	s.set(func(s *server) {
		s.status = 0
		s.body = archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 200)})
		s.etag = `"v2"`
	})

	c.advance(time.Minute - time.Second)
	ttl(t, r, "provider.example", "hosting")

	if n := len(s.requests()); n != 2 {
		t.Errorf("%d requests; want no retry within the minute", n)
	}

	c.advance(time.Second)

	if got := ttl(t, r, "provider.example", "hosting"); got != "200" {
		t.Errorf("after the retry: TTL %s", got)
	}
}

func TestConcurrentFirstDownload(t *testing.T) {
	r, s, _ := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: hosting}))
	block := make(chan struct{})
	s.set(func(s *server) { s.block = block })

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := r.Template(context.Background(), "provider.example", "hosting"); err != nil {
				t.Error(err)
			}
		})
	}

	waitFor(s)
	time.Sleep(20 * time.Millisecond)
	close(block)
	wg.Wait()

	if n := len(s.requests()); n != 1 {
		t.Errorf("downloaded %d times; want once", n)
	}
}

func TestRefreshDoesNotBlock(t *testing.T) {
	r, s, c := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 100)}))
	ttl(t, r, "provider.example", "hosting")

	block := make(chan struct{})
	s.set(func(s *server) {
		s.block = block
		s.body = archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 200)})
		s.etag = `"v2"`
	})
	c.advance(registry.DefaultRefresh)

	done := make(chan struct{})
	go func() {
		defer close(done)

		if got := ttl(t, r, "provider.example", "hosting"); got != "200" {
			t.Errorf("the refreshing caller: TTL %s", got)
		}
	}()

	waitFor(s)

	// While the refresh waits on the server, others get the old snapshot.
	if got := ttl(t, r, "provider.example", "hosting"); got != "100" {
		t.Errorf("during the refresh: TTL %s; want the old snapshot", got)
	}

	close(block)
	<-done

	if got := ttl(t, r, "provider.example", "hosting"); got != "200" {
		t.Errorf("after the refresh: TTL %s", got)
	}
}

// waitFor waits until a request is waiting on s.
func waitFor(s *server) {
	for {
		s.mu.Lock()
		n := s.waiting
		s.mu.Unlock()

		if n > 0 {
			return
		}

		time.Sleep(time.Millisecond)
	}
}

func TestWaitCanceled(t *testing.T) {
	r, s, _ := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: hosting}))
	block := make(chan struct{})
	s.set(func(s *server) { s.block = block })

	started := make(chan error, 1)

	go func() {
		_, err := r.Template(context.Background(), "provider.example", "hosting")
		started <- err
	}()

	waitFor(s)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if tm, err := r.Template(ctx, "provider.example", "hosting"); !errors.Is(err, registry.ErrFetch) || !errors.Is(err, context.Canceled) || tm != nil {
		t.Errorf("got %v, %v; want ErrFetch and context.Canceled", tm, err)
	}

	close(block)

	if err := <-started; err != nil {
		t.Errorf("the caller that started the download: %v", err)
	}
}

func TestDownloaderCanceled(t *testing.T) {
	r, s, _ := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: hosting}))
	block := make(chan struct{})
	s.set(func(s *server) { s.block = block })

	ctx, cancel := context.WithCancel(t.Context())
	started := make(chan error, 1)

	go func() {
		_, err := r.Template(ctx, "provider.example", "hosting")
		started <- err
	}()

	waitFor(s)

	waiting := make(chan error, 1)

	go func() {
		_, err := r.Template(t.Context(), "provider.example", "hosting")
		waiting <- err
	}()

	cancel()

	if err := <-started; !errors.Is(err, registry.ErrFetch) || !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that started the download: %v; want ErrFetch and context.Canceled", err)
	}

	close(block)

	if err := <-waiting; err != nil {
		t.Errorf("another caller: %v", err)
	}

	ttl(t, r, "provider.example", "hosting")

	if n := len(s.requests()); n != 1 {
		t.Errorf("%d requests; want the one download", n)
	}
}

func TestRefresherCanceled(t *testing.T) {
	r, s, c := setup(t, archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 100)}))
	ttl(t, r, "provider.example", "hosting")

	block := make(chan struct{})
	s.set(func(s *server) {
		s.block = block
		s.body = archive(t, entry{name: "provider.example.hosting.json", body: tmpl("provider.example", "hosting", 200)})
		s.etag = `"v2"`
	})
	c.advance(registry.DefaultRefresh)

	ctx, cancel := context.WithCancel(t.Context())
	started := make(chan string, 1)

	go func() {
		tm, err := r.Template(ctx, "provider.example", "hosting")
		if err != nil {
			t.Error(err)
			started <- ""

			return
		}

		started <- tm.Records[0].TTL
	}()

	waitFor(s)
	cancel()

	if got := <-started; got != "100" {
		t.Errorf("the caller that started the refresh: TTL %s; want the old snapshot", got)
	}

	close(block)

	// The refresh goes on without that caller.
	for deadline := time.Now().Add(5 * time.Second); ttl(t, r, "provider.example", "hosting") != "200"; {
		if time.Now().After(deadline) {
			t.Fatal("the refresh did not finish")
		}

		time.Sleep(time.Millisecond)
	}
}

func TestDownloadTimeout(t *testing.T) {
	var left time.Duration

	r := &registry.Client{HTTP: doFunc(func(req *http.Request) (*http.Response, error) {
		if d, ok := req.Context().Deadline(); ok {
			left = time.Until(d)
		}

		return nil, errors.New("connection refused")
	})}

	_, _ = r.Template(context.Background(), "provider.example", "hosting")

	if left <= time.Minute || left > 2*time.Minute {
		t.Errorf("a download may take %s; want 2 minutes", left)
	}
}

func TestInvalidInput(t *testing.T) {
	r, s, _ := setup(t, nil)

	for _, ids := range [][2]string{{"", "hosting"}, {"provider.example", ""}, {"provider/example", "hosting"}, {"provider.example", "host ing"}, {strings.Repeat("a", 64), "hosting"}} {
		if tm, err := r.Template(t.Context(), ids[0], ids[1]); !errors.Is(err, registry.ErrInvalidInput) || tm != nil {
			t.Errorf("%q: got %v, %v; want ErrInvalidInput", ids, tm, err)
		}
	}

	if tm, err := (&registry.Client{}).Template(t.Context(), "provider.example", "hosting"); !errors.Is(err, registry.ErrInvalidInput) || tm != nil {
		t.Errorf("no HTTP client: got %v, %v; want ErrInvalidInput", tm, err)
	}

	if n := len(s.requests()); n != 0 {
		t.Errorf("%d requests; want none", n)
	}
}

func TestDefaults(t *testing.T) {
	if registry.DefaultURL != "https://codeload.github.com/Domain-Connect/Templates/tar.gz/refs/heads/master" {
		t.Errorf("DefaultURL is %s", registry.DefaultURL)
	}

	if registry.DefaultRefresh != 10*time.Minute {
		t.Errorf("DefaultRefresh is %s", registry.DefaultRefresh)
	}

	var asked string

	r := &registry.Client{HTTP: doFunc(func(req *http.Request) (*http.Response, error) {
		asked = req.URL.String()

		return nil, errors.New("connection refused")
	})}

	_, _ = r.Template(t.Context(), "provider.example", "hosting")

	if asked != registry.DefaultURL {
		t.Errorf("asked %s; want DefaultURL", asked)
	}
}

type doFunc func(*http.Request) (*http.Response, error)

func (f doFunc) Do(req *http.Request) (*http.Response, error) { return f(req) }

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// manyFiles returns an archive of n files: one template, then empty files
// that are not templates.
func manyFiles(t *testing.T, n int) []byte {
	t.Helper()

	entries := make([]entry, n)
	entries[0] = entry{name: "f0.example.svc.json", body: tmpl("f0.example", "svc", 300)}

	for i := 1; i < n; i++ {
		entries[i] = entry{name: "f" + strconv.Itoa(i) + ".txt"}
	}

	return archive(t, entries...)
}

// big returns an archive with the hosting template and a file of size
// bytes, random or zeros, gzipped at level.
func big(t *testing.T, level int, size int64, random bool) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		t.Fatal(err)
	}

	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "Templates-master/provider.example.hosting.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(hosting))}); err != nil {
		t.Fatal(err)
	}

	if _, err := tw.Write([]byte(hosting)); err != nil {
		t.Fatal(err)
	}

	if err := tw.WriteHeader(&tar.Header{Name: "Templates-master/big.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: size}); err != nil {
		t.Fatal(err)
	}

	chunk := make([]byte, 1<<20)
	for left := size; left > 0; left -= int64(len(chunk)) {
		if random {
			_, _ = rand.Read(chunk)
		}

		if _, err := tw.Write(chunk[:min(left, int64(len(chunk)))]); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}
