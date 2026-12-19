package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// fakeSearx is SearXNG's /search and /healthz as the adapter calls them: it records the query
// parameters and answers what the test set.
type fakeSearx struct {
	mu      sync.Mutex
	queries []url.Values
	status  int
	body    string
	healthy bool
	block   chan struct{}
}

func (f *fakeSearx) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if !f.healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "OK")
	case "/search":
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.Query())
		f.mu.Unlock()
		if f.block != nil {
			<-f.block
		}
		w.WriteHeader(f.status)
		_, _ = io.WriteString(w, f.body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func setup(t *testing.T, f *fakeSearx) (*httptest.Server, *adapter) {
	t.Helper()
	searx := httptest.NewServer(f)
	t.Cleanup(searx.Close)
	a := newAdapter(searx.URL, 2*time.Second, 2)
	srv := httptest.NewServer(a.handler())
	t.Cleanup(srv.Close)
	return srv, a
}

func post(t *testing.T, srv *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/v1/search", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatalf("answer is not JSON: %v", err)
	}
	return resp.StatusCode, v
}

const oneResult = `{"results": [{"url": "https://example.org/a", "title": "A", "content": "about a", "engine": "brave"}],
  "suggestions": ["b"]}`

func TestSearchPassesParameters(t *testing.T) {
	f := &fakeSearx{status: 200, body: oneResult}
	srv, _ := setup(t, f)
	status, v := post(t, srv, `{"query": "  what is tdx  ", "language": "en-US", "time_range": "week", "safesearch": 2,
		"max_results": 3, "page": 2}`)
	if status != 200 {
		t.Fatalf("status %d %v", status, v)
	}
	q := f.queries[0]
	want := map[string]string{"q": "what is tdx", "format": "json", "language": "en-US", "time_range": "week",
		"safesearch": "2", "pageno": "2"}
	for k, w := range want {
		if q.Get(k) != w {
			t.Errorf("%s = %q, want %q", k, q.Get(k), w)
		}
	}
	if len(q) != len(want) {
		t.Errorf("unexpected parameters %v", q)
	}
	results := v["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["snippet"] != "about a" || results[0].(map[string]any)["engine"] != "brave" {
		t.Errorf("results %v", results)
	}
	if s := v["suggestions"].([]any); len(s) != 1 || s[0] != "b" {
		t.Errorf("suggestions %v", s)
	}
	if len(v) != 2 {
		t.Errorf("answer has members %v", v)
	}
}

func TestDefaults(t *testing.T) {
	f := &fakeSearx{status: 200, body: `{"results": [], "suggestions": []}`}
	srv, _ := setup(t, f)
	status, v := post(t, srv, `{"query": "x"}`)
	if status != 200 {
		t.Fatalf("status %d %v", status, v)
	}
	q := f.queries[0]
	if q.Get("safesearch") != "1" || q.Get("pageno") != "1" || q.Has("language") || q.Has("time_range") {
		t.Errorf("defaults %v", q)
	}
	if r := v["results"].([]any); len(r) != 0 {
		t.Errorf("results %v", r)
	}
}

func TestRefusals(t *testing.T) {
	f := &fakeSearx{status: 200, body: oneResult}
	srv, _ := setup(t, f)
	long := strings.Repeat("é", 501)
	cases := map[string]struct{ body, field string }{
		"not JSON":             {`query=x`, "body"},
		"array":                {`["x"]`, "body"},
		"trailing data":        {`{"query": "x"} {}`, "body"},
		"unknown member":       {`{"query": "x", "engine": "google"}`, "body"},
		"no query":             {`{}`, "query"},
		"empty query":          {`{"query": "   "}`, "query"},
		"query not a string":   {`{"query": 5}`, "body"},
		"query too long":       {`{"query": "` + long + `"}`, "query"},
		"control in query":     {`{"query": "a\u0000b"}`, "query"},
		"newline in query":     {`{"query": "a\nb"}`, "query"},
		"bidi control":         {`{"query": "a\u202eb"}`, "query"},
		"zero-width":           {`{"query": "a\u200bb"}`, "query"},
		"bad language":         {`{"query": "x", "language": "EN"}`, "language"},
		"bad time range":       {`{"query": "x", "time_range": "hour"}`, "time_range"},
		"safesearch high":      {`{"query": "x", "safesearch": 3}`, "safesearch"},
		"safesearch fraction":  {`{"query": "x", "safesearch": 1.5}`, "body"},
		"max_results zero":     {`{"query": "x", "max_results": 0}`, "max_results"},
		"max_results too many": {`{"query": "x", "max_results": 11}`, "max_results"},
		"page too far":         {`{"query": "x", "page": 4}`, "page"},
	}
	for name, c := range cases {
		status, v := post(t, srv, c.body)
		if status != 400 || v["error"] != "invalid_request" || v["field"] != c.field {
			t.Errorf("%s: %d %v", name, status, v)
		}
	}
	if len(f.queries) != 0 {
		t.Errorf("a refused request reached SearXNG: %v", f.queries)
	}
	// 500 characters (not bytes) is the limit.
	status, v := post(t, srv, `{"query": "`+strings.Repeat("é", 500)+`"}`)
	if status != 200 {
		t.Errorf("500 characters: %d %v", status, v)
	}
}

func TestTooLarge(t *testing.T) {
	srv, _ := setup(t, &fakeSearx{status: 200, body: oneResult})
	status, v := post(t, srv, `{"query": "x", "pad": "`+strings.Repeat("a", maxBodyBytes)+`"}`)
	if status != 413 || v["error"] != "too_large" {
		t.Errorf("%d %v", status, v)
	}
}

func TestSearxFailures(t *testing.T) {
	for name, f := range map[string]*fakeSearx{
		"status":    {status: 500, body: `{}`},
		"not JSON":  {status: 200, body: `<html>`},
		"too large": {status: 200, body: `{"results": [], "x": "` + strings.Repeat("a", maxSearxBytes) + `"}`},
	} {
		srv, _ := setup(t, f)
		status, v := post(t, srv, `{"query": "x"}`)
		if status != 502 || v["error"] != "search_unavailable" {
			t.Errorf("%s: %d %v", name, status, v)
		}
	}
	srv, _ := setup(t, &fakeSearx{status: 200, body: oneResult})
	a := newAdapter("http://127.0.0.1:1", time.Second, 1)
	down := httptest.NewServer(a.handler())
	defer down.Close()
	if status, v := post(t, down, `{"query": "x"}`); status != 502 || v["error"] != "search_unavailable" {
		t.Errorf("SearXNG down: %d %v", status, v)
	}
	_ = srv
}

func TestNoQueryInLogs(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(io.Discard)
	srv, _ := setup(t, &fakeSearx{status: 500, body: `secret-answer`})
	post(t, srv, `{"query": "my private question"}`)
	down := httptest.NewServer(newAdapter("http://127.0.0.1:1", time.Second, 1).handler())
	defer down.Close()
	post(t, down, `{"query": "my private question"}`)
	if strings.Contains(buf.String(), "private") || strings.Contains(buf.String(), "secret-answer") {
		t.Errorf("the log holds the query or the answer: %q", buf.String())
	}
	if strings.Count(buf.String(), "search failed") != 2 {
		t.Errorf("both failures are logged by their reason: %q", buf.String())
	}
}

func TestBusy(t *testing.T) {
	f := &fakeSearx{status: 200, body: oneResult, block: make(chan struct{})}
	srv, _ := setup(t, f)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); post(t, srv, `{"query": "x"}`) }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		n := len(f.queries)
		f.mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	status, v := post(t, srv, `{"query": "x"}`)
	close(f.block)
	wg.Wait()
	if status != 503 || v["error"] != "busy" {
		t.Errorf("third search at once: %d %v", status, v)
	}
}

func TestShape(t *testing.T) {
	raw := searxAnswer{}
	add := func(u, title, content, engine string) {
		raw.Results = append(raw.Results, struct {
			URL     string `json:"url"`
			Title   string `json:"title"`
			Content string `json:"content"`
			Engine  string `json:"engine"`
		}{u, title, content, engine})
	}
	add("javascript:alert(1)", "js", "", "bing")
	add("ftp://example.org/x", "ftp", "", "bing")
	add("https://user:pw@example.org/", "creds", "", "bing")
	add("/relative", "rel", "", "bing")
	add("https://example.org/has space", "space", "", "bing")
	add("https://example.org/\u202e", "bidi", "", "bing")
	add("https://"+strings.Repeat("a", maxURLBytes)+".org/", "long", "", "bing")
	add("https://example.org/1", "  One \n\t title\u200b\u202e  ", strings.Repeat("s", 2000), "Brave")
	add("https://example.org/1", "duplicate", "", "bing")
	add("http://example.org/2", strings.Repeat("t", 400), "x", "not an engine!")
	add("https://example.org/3", "three", "", "bing")
	add("https://example.org/4", "four", "", "bing")
	raw.Suggestions = []string{"", " a ", strings.Repeat("b", 300), "c", "d", "e", "f", "g"}
	out := shape(raw, 3)
	if len(out.Results) != 3 {
		t.Fatalf("results %v", out.Results)
	}
	if r := out.Results[0]; r.URL != "https://example.org/1" || r.Title != "One title" || utf8.RuneCountInString(r.Snippet) != maxSnippetRunes || r.Engine != "brave" {
		t.Errorf("first %+v", r)
	}
	if r := out.Results[1]; r.URL != "http://example.org/2" || utf8.RuneCountInString(r.Title) != maxTitleRunes || r.Engine != "" {
		t.Errorf("second %+v", r)
	}
	if out.Results[2].URL != "https://example.org/3" {
		t.Errorf("third %+v", out.Results[2])
	}
	if len(out.Suggestions) != maxSuggestions || out.Suggestions[0] != "a" || utf8.RuneCountInString(out.Suggestions[1]) != maxSuggestionRunes {
		t.Errorf("suggestions %q", out.Suggestions)
	}
	if empty := shape(searxAnswer{}, 5); empty.Results == nil || empty.Suggestions == nil {
		t.Error("empty lists must be [] in JSON, not null")
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"":               "",
		"   ":            "",
		" a  b ":         "a b",
		"a\u00a0b":       "a b",
		"a\u2028b":       "a b",
		"a\u200bb\ufeff": "ab",
		"a\U000E0041b":   "ab",
		"\xff\xfeabc":    "abc",
		"abcdef":         "abcde",
		"abcd ef":        "abcd",
		"ab\u0000cdef":   "abcde",
	} {
		if got := clean(in, 5); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHealth(t *testing.T) {
	f := &fakeSearx{status: 200, body: oneResult}
	srv, _ := setup(t, f)
	get := func() int {
		resp, err := http.Get(srv.URL + "/health")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if get() != 503 {
		t.Error("healthy while SearXNG is not")
	}
	f.healthy = true
	if get() != 200 {
		t.Error("unhealthy while SearXNG is")
	}
}

func TestOnlyTheRoute(t *testing.T) {
	srv, _ := setup(t, &fakeSearx{status: 200, body: oneResult, healthy: true})
	for _, c := range []struct{ method, path string }{{"GET", "/v1/search"}, {"POST", "/search"}, {"POST", "/health"}, {"GET", "/"}} {
		req, _ := http.NewRequest(c.method, srv.URL+c.path, strings.NewReader(`{"query": "x"}`))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 && resp.StatusCode != 405 {
			t.Errorf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
}

func init() { log.SetOutput(io.Discard) }
