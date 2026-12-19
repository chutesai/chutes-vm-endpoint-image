// Command search-adapter is the search VM's application behind tdx-gate: one route that runs a
// web search through the VM's SearXNG and answers a small, bounded result list.
//
//	POST /v1/search   {"query", "language"?, "time_range"?, "safesearch"?, "max_results"?, "page"?}
//	                  -> 200 {"results": [{"url", "title", "snippet", "engine"}], "suggestions": [...]}
//	GET  /health      200 when SearXNG answers its /healthz, else 503
//
// It listens on the loopback only (the gate forwards the opened request here, and seals the
// answer). It logs nothing about a request: no query, no result, no timing per request. Its
// refusals are 400, 413, 502 and 503 with {"error": <code>} (and "field" on a 400); it never
// answers 401 or 403.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxBodyBytes       = 16 << 10
	maxQueryRunes      = 500
	maxTitleRunes      = 300
	maxSnippetRunes    = 1500
	maxURLBytes        = 2048
	maxSuggestions     = 5
	maxSuggestionRunes = 200
	maxSearxBytes      = 4 << 20
	defaultResults     = 5
	maxResults         = 10
	maxPage            = 3
)

var (
	languagePattern = regexp.MustCompile(`^(all|auto|[a-z]{2,3}(-[A-Z]{2})?)$`)
	enginePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.-]{0,63}$`)
	timeRanges      = map[string]bool{"day": true, "week": true, "month": true, "year": true}
)

// request is the route's body. Unknown members are refused.
type request struct {
	Query      *string `json:"query"`
	Language   *string `json:"language"`
	TimeRange  *string `json:"time_range"`
	SafeSearch *int    `json:"safesearch"`
	MaxResults *int    `json:"max_results"`
	Page       *int    `json:"page"`
}

type result struct {
	URL     string `json:"url"`
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
	Engine  string `json:"engine"`
}

type answer struct {
	Results     []result `json:"results"`
	Suggestions []string `json:"suggestions"`
}

// searxAnswer is the part of SearXNG's format=json answer the adapter reads.
type searxAnswer struct {
	Results []struct {
		URL     string `json:"url"`
		Title   string `json:"title"`
		Content string `json:"content"`
		Engine  string `json:"engine"`
	} `json:"results"`
	Suggestions []string `json:"suggestions"`
}

// search is one checked query, as SearXNG's parameters.
type search struct {
	query, language, timeRange string
	safeSearch, max, page      int
}

type refusal struct {
	status int
	code   string
	field  string
}

func (r *refusal) Error() string { return r.code }

func invalid(field string) *refusal {
	return &refusal{status: http.StatusBadRequest, code: "invalid_request", field: field}
}

// parse reads and checks the body: one JSON object, no unknown member, nothing after it.
func parse(body []byte) (search, *refusal) {
	var req request
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return search{}, invalid("body")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return search{}, invalid("body")
	}
	s := search{safeSearch: 1, max: defaultResults, page: 1}
	if req.Query == nil {
		return s, invalid("query")
	}
	q := strings.TrimSpace(*req.Query)
	if !utf8.ValidString(q) || q == "" || utf8.RuneCountInString(q) > maxQueryRunes || strings.IndexFunc(q, hidden) >= 0 {
		return s, invalid("query")
	}
	s.query = q
	if req.Language != nil {
		if !languagePattern.MatchString(*req.Language) {
			return s, invalid("language")
		}
		s.language = *req.Language
	}
	if req.TimeRange != nil {
		if !timeRanges[*req.TimeRange] {
			return s, invalid("time_range")
		}
		s.timeRange = *req.TimeRange
	}
	if req.SafeSearch != nil {
		if *req.SafeSearch < 0 || *req.SafeSearch > 2 {
			return s, invalid("safesearch")
		}
		s.safeSearch = *req.SafeSearch
	}
	if req.MaxResults != nil {
		if *req.MaxResults < 1 || *req.MaxResults > maxResults {
			return s, invalid("max_results")
		}
		s.max = *req.MaxResults
	}
	if req.Page != nil {
		if *req.Page < 1 || *req.Page > maxPage {
			return s, invalid("page")
		}
		s.page = *req.Page
	}
	return s, nil
}

// hidden is a character a query may not carry and a result loses: controls, format characters
// (bidi controls, zero-width characters, tag characters), line and paragraph separators.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError
}

// clean drops hidden characters, folds each whitespace run to one space, trims, and cuts to n
// runes.
func clean(s string, n int) string {
	var b strings.Builder
	count, pendingSpace := 0, false
	for _, r := range strings.ToValidUTF8(s, "") {
		if unicode.IsSpace(r) {
			pendingSpace = count > 0
			continue
		}
		if hidden(r) {
			continue
		}
		need := 1
		if pendingSpace {
			need = 2
		}
		if count+need > n {
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
			count++
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// resultURL is u when it is an absolute http or https URL with a host and no credentials, at
// most maxURLBytes long, without spaces or hidden characters; else "".
func resultURL(u string) string {
	if len(u) > maxURLBytes || !utf8.ValidString(u) ||
		strings.IndexFunc(u, func(r rune) bool { return hidden(r) || unicode.IsSpace(r) }) >= 0 {
		return ""
	}
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	out := parsed.String()
	if len(out) > maxURLBytes {
		return ""
	}
	return out
}

// shape turns SearXNG's answer into the route's: at most max results with a usable URL (each URL
// once), every text cleaned and bounded, at most maxSuggestions suggestions.
func shape(raw searxAnswer, max int) answer {
	out := answer{Results: []result{}, Suggestions: []string{}}
	seen := map[string]bool{}
	for _, r := range raw.Results {
		if len(out.Results) == max {
			break
		}
		u := resultURL(r.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		engine := strings.ToLower(r.Engine)
		if !enginePattern.MatchString(engine) {
			engine = ""
		}
		out.Results = append(out.Results, result{
			URL:     u,
			Title:   clean(r.Title, maxTitleRunes),
			Snippet: clean(r.Content, maxSnippetRunes),
			Engine:  engine,
		})
	}
	for _, s := range raw.Suggestions {
		if len(out.Suggestions) == maxSuggestions {
			break
		}
		if c := clean(s, maxSuggestionRunes); c != "" {
			out.Suggestions = append(out.Suggestions, c)
		}
	}
	return out
}

type adapter struct {
	searx  string // SearXNG's base URL, "http://127.0.0.1:8888"
	client *http.Client
	slots  chan struct{}
}

func newAdapter(searx string, timeout time.Duration, inflight int) *adapter {
	return &adapter{
		searx: strings.TrimRight(searx, "/"),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
				MaxIdleConnsPerHost: inflight,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		slots: make(chan struct{}, inflight),
	}
}

func (a *adapter) query(ctx context.Context, s search) (searxAnswer, error) {
	v := url.Values{}
	v.Set("q", s.query)
	v.Set("format", "json")
	v.Set("pageno", strconv.Itoa(s.page))
	v.Set("safesearch", strconv.Itoa(s.safeSearch))
	if s.language != "" {
		v.Set("language", s.language)
	}
	if s.timeRange != "" {
		v.Set("time_range", s.timeRange)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.searx+"/search?"+v.Encode(), nil)
	if err != nil {
		return searxAnswer{}, errors.New("request not built")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return searxAnswer{}, errors.New("searxng did not answer")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSearxBytes+1))
	if err != nil || len(raw) > maxSearxBytes {
		return searxAnswer{}, errors.New("searxng's answer is too large or cut")
	}
	if resp.StatusCode != http.StatusOK {
		return searxAnswer{}, errors.New("searxng answered status " + strconv.Itoa(resp.StatusCode))
	}
	var out searxAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		return searxAnswer{}, errors.New("searxng's answer is not its JSON")
	}
	return out, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func refuse(w http.ResponseWriter, r *refusal) {
	v := map[string]string{"error": r.code}
	if r.field != "" {
		v["field"] = r.field
	}
	writeJSON(w, r.status, v)
}

func (a *adapter) handleSearch(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		refuse(w, invalid("body"))
		return
	}
	if len(body) > maxBodyBytes {
		refuse(w, &refusal{status: http.StatusRequestEntityTooLarge, code: "too_large"})
		return
	}
	s, ref := parse(body)
	if ref != nil {
		refuse(w, ref)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		refuse(w, &refusal{status: http.StatusServiceUnavailable, code: "busy"})
		return
	}
	raw, err := a.query(r.Context(), s)
	if err != nil {
		// The reason only, never the query.
		log.Printf("search failed: %v", err)
		refuse(w, &refusal{status: http.StatusBadGateway, code: "search_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, shape(raw, s.max))
}

func (a *adapter) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.searx+"/healthz", nil)
	if err == nil {
		var resp *http.Response
		if resp, err = a.client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode > 299 {
				err = errors.New("unhealthy")
			}
		}
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *adapter) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/search", a.handleSearch)
	mux.HandleFunc("GET /health", a.handleHealth)
	return mux
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "loopback address (tdx-gate forwards here)")
	searx := flag.String("searxng", "http://127.0.0.1:8888", "SearXNG's base URL")
	timeout := flag.Duration("timeout", 10*time.Second, "one search's deadline")
	inflight := flag.Int("inflight", 32, "searches at once (beyond: 503 busy)")
	flag.Parse()
	a := newAdapter(*searx, *timeout, *inflight)
	srv := &http.Server{Addr: *listen, Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	log.Printf("search-adapter on %s, SearXNG at %s", *listen, *searx)
	log.Fatal(srv.ListenAndServe())
}
