// Package scaningest turns scanner output files into typed asset and
// finding items.
//
// Supported inputs: bbot JSONL event streams, nmap -oX XML, httpx -jsonl
// probe results, and nuclei -jsonl matches. The parsers read typed fields
// only (host, port, url, status code) and validate every value before it
// becomes an asset item: hosts must be a valid IP or hostname, URLs must be
// http(s) with a valid host and have any userinfo stripped, service names
// and technology tokens are reduced to bounded character sets, and titles
// are collapsed and capped. Free-text fields in a scanner file (banners,
// template descriptions, finding payloads) never contribute hosts or URLs,
// so a crafted line in a scan file cannot smuggle new targets into the
// asset graph.
package scaningest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Caps bounding what one file may yield. MaxInputBytes bounds the whole
// input; MaxLineBytes bounds one JSONL record (longer lines are counted and
// skipped without losing the lines around them); MaxItems bounds the assets
// plus findings a file may produce (the rest is counted via Truncated).
const (
	MaxInputBytes = 64 << 20
	MaxLineBytes  = 1 << 20
	MaxItems      = 50000
)

// FindingItem is one scanner finding (currently from nuclei matches).
// Severity is normalized to critical|high|medium|low|info.
type FindingItem struct {
	VulnClass string `json:"vuln_class"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Host      string `json:"host,omitempty"`
}

// Result is what one parsed file yields.
type Result struct {
	Format     string         `json:"format"`
	Events     int            `json:"events"`          // records decoded
	Assets     []db.AssetItem `json:"assets,omitempty"` // typed asset items, in first-seen order
	Findings   []FindingItem  `json:"findings,omitempty"`
	Skipped    int            `json:"skipped_lines"`   // JSONL lines that did not decode
	Oversized  int            `json:"oversized_lines"` // JSONL lines over MaxLineBytes
	OutOfScope int            `json:"out_of_scope_events"` // bbot events with scope_distance >= 1
	Truncated  bool           `json:"truncated"`       // item cap reached; tail was dropped
}

// Options tunes parsing. InScopeOnly drops bbot events whose
// scope_distance is >= 1 from the asset list (they are still counted in
// OutOfScope). The agent tool sets it: a scan the agent ran must not expand
// the task's asset set with third-party hosts the scanner tagged as
// out of scope. The operator-facing HTTP ingest leaves it unset.
type Options struct {
	InScopeOnly bool
}

// Parse reads one scanner output (capped at MaxInputBytes) in the given
// format ("bbot", "nmap", "httpx", "nuclei", or "auto" to detect) and
// returns the typed items it contains.
func Parse(format string, r io.Reader, opts Options) (*Result, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "auto"
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxInputBytes {
		return nil, fmt.Errorf("input exceeds the %d MiB ingestion cap", MaxInputBytes>>20)
	}
	if format == "auto" {
		format = Detect(data)
		if format == "" {
			return nil, errors.New("cannot detect scanner format: expected bbot JSONL, nmap -oX XML, httpx -jsonl, or nuclei -jsonl")
		}
	}
	res := &Result{Format: format}
	switch format {
	case "bbot":
		err = parseBBOT(data, opts, res)
	case "nmap":
		err = parseNmap(data, res)
	case "httpx":
		err = parseHttpx(data, res)
	case "nuclei":
		err = parseNuclei(data, res)
	default:
		return nil, fmt.Errorf("unsupported format %q (want bbot, nmap, httpx, nuclei, or auto)", format)
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Detect guesses the scanner format from the first bytes of input.
func Detect(data []byte) string {
	trimmed := bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf")
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '<' {
		return "nmap"
	}
	// First JSONL record: bbot events carry "type", nuclei matches carry
	// "template-id", httpx results carry "url" without either.
	line := trimmed
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	var peek map[string]json.RawMessage
	if json.Unmarshal(line, &peek) != nil {
		return ""
	}
	if _, ok := peek["template-id"]; ok {
		return "nuclei"
	}
	if _, ok := peek["type"]; ok {
		return "bbot"
	}
	if _, ok := peek["url"]; ok {
		return "httpx"
	}
	return ""
}

// ---- shared validation helpers ----

var hostnameRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// cleanHost returns h as a canonical IP string or a lower-case hostname, or
// "" when it is neither.
func cleanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if len(h) <= 253 && hostnameRe.MatchString(h) {
		return h
	}
	return ""
}

func isIPHost(h string) bool { return net.ParseIP(h) != nil }

// cleanURL re-serializes raw without userinfo or fragment and returns it
// with its cleaned host, or ("", "") when raw is not an http(s) URL with a
// valid host.
func cleanURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := cleanHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil
	u.Fragment = ""
	// Rebuild the host from the cleaned hostname so case/trailing-dot
	// variants of one URL dedupe together; keep an explicit port.
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(h, port)
	} else if strings.Contains(h, ":") { // bare IPv6 literal
		u.Host = "[" + h + "]"
	} else {
		u.Host = h
	}
	return u.String(), h
}

var serviceTokenRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// cleanService reduces a scanner service name to a bounded token.
func cleanService(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "/", "-")
	if serviceTokenRe.MatchString(s) {
		return s
	}
	return ""
}

var templateTokenRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,79}$`)

// cleanTemplateToken bounds a template identifier that lands in finding
// summaries.
func cleanTemplateToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if templateTokenRe.MatchString(s) {
		return s
	}
	return ""
}

// cleanTokenList bounds free-form token lists (technologies): printable
// ASCII, no brackets/quotes, collapsed whitespace, capped length and count.
func cleanTokenList(in []string, maxItems, maxLen int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.Join(strings.Fields(s), " ")
		if s == "" || len(s) > maxLen {
			continue
		}
		bad := false
		for _, r := range s {
			if r < 0x20 || r > 0x7e || strings.ContainsRune(`<>{}[]"'`, r) {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

// cleanText collapses whitespace and caps free text kept in an asset or
// finding field.
func cleanText(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	case "moderate":
		return "medium"
	case "informational":
		return "info"
	default:
		return "info"
	}
}

// ---- item accumulator with in-file merge/dedupe ----

type accumulator struct {
	res        *Result
	ipIndex    map[string]int      // ip -> index into res.Assets
	seenDomain map[string]bool     // subdomain/root_domain values
	seenURL    map[string]bool     // http service URLs
	seenOther  map[string]bool     // other-service dedupe key
	seenFind   map[string]bool     // finding dedupe key
}

func newAccumulator(res *Result) *accumulator {
	return &accumulator{
		res:        res,
		ipIndex:    map[string]int{},
		seenDomain: map[string]bool{},
		seenURL:    map[string]bool{},
		seenOther:  map[string]bool{},
		seenFind:   map[string]bool{},
	}
}

// full reports (and marks) whether the item cap is reached; checked once
// per record, so the last admitted record may take the total slightly
// past the cap.
func (a *accumulator) full() bool {
	if len(a.res.Assets)+len(a.res.Findings) < MaxItems {
		return false
	}
	a.res.Truncated = true
	return true
}

func (a *accumulator) add(asset db.AssetItem) {
	a.res.Assets = append(a.res.Assets, asset)
}

func (a *accumulator) addFinding(f FindingItem) bool {
	key := f.VulnClass + "|" + f.Name + "|" + f.Host + "|" + f.Evidence
	if a.seenFind[key] {
		return false
	}
	a.seenFind[key] = true
	a.res.Findings = append(a.res.Findings, f)
	return true
}

// addIP merges an IP observation into the file's single ip item for that
// address (union of bound domains; open ports keyed by port, preferring a
// named service).
func (a *accumulator) addIP(ip string, boundDomains []string, ports []db.PortService) {
	if ip == "" {
		return
	}
	idx, ok := a.ipIndex[ip]
	if !ok {
		a.ipIndex[ip] = len(a.res.Assets)
		a.add(db.AssetItem{Type: "ip", IP: ip, BoundDomains: boundDomains, OpenPorts: ports})
		return
	}
	it := &a.res.Assets[idx]
	for _, d := range boundDomains {
		if !containsString(it.BoundDomains, d) {
			it.BoundDomains = append(it.BoundDomains, d)
		}
	}
	for _, p := range ports {
		merged := false
		for i := range it.OpenPorts {
			if it.OpenPorts[i].Port == p.Port {
				if it.OpenPorts[i].Service == "" && p.Service != "" {
					it.OpenPorts[i].Service = p.Service
				}
				merged = true
				break
			}
		}
		if !merged {
			it.OpenPorts = append(it.OpenPorts, p)
		}
	}
}

func (a *accumulator) addSubdomain(domain string) {
	if domain == "" || a.seenDomain[domain] {
		return
	}
	a.seenDomain[domain] = true
	a.add(db.AssetItem{Type: "subdomain", Domain: domain})
}

// addHost registers a bare host as an ip or subdomain asset.
func (a *accumulator) addHost(host string) {
	if host == "" {
		return
	}
	if isIPHost(host) {
		a.addIP(host, nil, nil)
	} else {
		a.addSubdomain(host)
	}
}

func (a *accumulator) addHTTPService(it db.AssetItem) {
	if it.URL == "" || a.seenURL[it.URL] {
		return
	}
	a.seenURL[it.URL] = true
	a.add(it)
}

func (a *accumulator) addOtherService(it db.AssetItem) {
	key := it.Domain + "|" + it.IP + "|" + strconv.Itoa(it.Port) + "|" + it.ServiceName
	if a.seenOther[key] {
		return
	}
	a.seenOther[key] = true
	a.add(it)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ---- JSONL line iteration with a per-line cap ----

// eachLine calls fn for every line within MaxLineBytes and counts the rest
// as oversized. The input is already fully in memory (Parse caps it), so
// lines are split directly. A final line without a newline is delivered
// too, and blank lines are ignored. fn returning false stops iteration.
func eachLine(data []byte, res *Result, fn func(line []byte) bool) {
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) > MaxLineBytes {
			res.Oversized++
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if !fn(line) {
			return
		}
	}
}

// ---- bbot JSONL ----

type bbotRaw struct {
	Type          string          `json:"type"`
	Host          string          `json:"host"`
	URL           string          `json:"url"`
	Port          int             `json:"port"`
	ScopeDistance *int            `json:"scope_distance"`
	Data          json.RawMessage `json:"data"`
	DataJSON      json.RawMessage `json:"data_json"`
}

func (e *bbotRaw) dataString() string {
	for _, raw := range []json.RawMessage{e.Data, e.DataJSON} {
		if len(raw) == 0 || raw[0] == '{' || raw[0] == '[' {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	return ""
}

// statusCode extracts a typed status_code from the event payload object,
// when the scanner embedded one.
func (e *bbotRaw) statusCode() *int {
	for _, raw := range []json.RawMessage{e.DataJSON, e.Data} {
		if len(raw) == 0 || raw[0] != '{' {
			continue
		}
		var obj struct {
			StatusCode *int `json:"status_code"`
		}
		if json.Unmarshal(raw, &obj) == nil && obj.StatusCode != nil {
			return obj.StatusCode
		}
	}
	return nil
}

func parseBBOT(data []byte, opts Options, res *Result) error {
	acc := newAccumulator(res)
	eachLine(data, res, func(line []byte) bool {
		var ev bbotRaw
		if json.Unmarshal(line, &ev) != nil {
			res.Skipped++
			return true
		}
		res.Events++
		outOfScope := ev.ScopeDistance != nil && *ev.ScopeDistance >= 1
		if outOfScope {
			res.OutOfScope++
			if opts.InScopeOnly {
				return true
			}
		}
		if acc.full() {
			return false
		}
		switch strings.ToUpper(strings.TrimSpace(ev.Type)) {
		case "DNS_NAME":
			h := cleanHost(ev.Host)
			if h == "" {
				h = cleanHost(ev.dataString())
			}
			acc.addHost(h)
		case "IP_ADDRESS":
			h := cleanHost(ev.Host)
			if h == "" {
				h = cleanHost(ev.dataString())
			}
			if h != "" && isIPHost(h) {
				acc.addIP(h, nil, nil)
			}
		case "OPEN_TCP_PORT":
			host, port := splitHostPort(&ev)
			h := cleanHost(host)
			if h == "" || port == 0 {
				return true
			}
			if isIPHost(h) {
				acc.addIP(h, nil, []db.PortService{{Port: port}})
			} else {
				acc.addSubdomain(h)
			}
		case "URL", "HTTP_RESPONSE":
			raw := ev.URL
			if raw == "" {
				raw = ev.dataString()
			}
			u, _ := cleanURL(raw)
			if u == "" {
				return true
			}
			acc.addHTTPService(db.AssetItem{
				Type:       "service",
				URL:        u,
				StatusCode: ev.statusCode(),
			})
		default:
			// FINDING, VULNERABILITY, EMAIL_ADDRESS, ... carry no
			// typed asset fields we ingest; their payloads stay
			// out of the asset graph entirely.
		}
		return true
	})
	return nil
}

// splitHostPort resolves an OPEN_TCP_PORT event's host and port from the
// typed fields: an explicit port field wins, then a host:port form, then a
// trailing :port in the data string.
func splitHostPort(ev *bbotRaw) (string, int) {
	host := strings.TrimSpace(ev.Host)
	port := ev.Port
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if port == 0 {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
	}
	if port == 0 {
		if h, p, err := net.SplitHostPort(strings.TrimSpace(ev.dataString())); err == nil {
			if host == "" {
				host = h
			}
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
	}
	if port < 1 || port > 65535 {
		port = 0
	}
	return host, port
}

// ---- nmap -oX XML ----

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Svc struct {
			Name   string `xml:"name,attr"`
			Tunnel string `xml:"tunnel,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

func parseNmap(data []byte, res *Result) error {
	acc := newAccumulator(res)
	dec := xml.NewDecoder(bytes.NewReader(data))
	root := false
	hosts := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no nmaprun element")
			}
			return nil
		}
		if err != nil {
			// A file cut short keeps the hosts read before the cut.
			if hosts > 0 {
				res.Truncated = true
				return nil
			}
			return fmt.Errorf("nmap XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "nmaprun" {
			root = true
			continue
		}
		if se.Name.Local != "host" {
			continue
		}
		var h nmapHost
		if err := dec.DecodeElement(&h, &se); err != nil {
			res.Skipped++
			continue
		}
		hosts++
		res.Events++
		if acc.full() {
			return nil
		}
		ingestNmapHost(&h, acc)
	}
}

func ingestNmapHost(h *nmapHost, acc *accumulator) {
	if h.Status.State != "" && h.Status.State != "up" {
		return
	}
	ip := ""
	fallback := ""
	for _, a := range h.Addrs {
		c := cleanHost(a.Addr)
		if c == "" {
			continue
		}
		if fallback == "" {
			fallback = c
		}
		if a.Type == "ipv4" || (a.Type == "" && strings.Contains(c, ".")) {
			ip = c
			break
		}
	}
	if ip == "" {
		ip = fallback
	}
	hostname := ""
	for _, n := range h.Names {
		if c := cleanHost(n.Name); c != "" && !isIPHost(c) {
			hostname = c
			break
		}
	}

	var ports []db.PortService
	type openPort struct {
		port   int
		svc    string
		tunnel string
	}
	var opens []openPort
	for _, p := range h.Ports {
		if p.State.State != "open" {
			continue
		}
		n, err := strconv.Atoi(p.ID)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		svc := cleanService(p.Svc.Name)
		ports = append(ports, db.PortService{Port: n, Service: svc})
		opens = append(opens, openPort{port: n, svc: svc, tunnel: strings.ToLower(strings.TrimSpace(p.Svc.Tunnel))})
	}

	if ip != "" {
		var bound []string
		if hostname != "" {
			bound = []string{hostname}
		}
		acc.addIP(ip, bound, ports)
	} else if hostname != "" {
		acc.addSubdomain(hostname)
	}

	urlHost := hostname
	if urlHost == "" {
		urlHost = ip
	}
	for _, op := range opens {
		isHTTP := op.svc == "http" || op.svc == "https"
		if isHTTP && urlHost != "" {
			scheme := "http"
			if op.svc == "https" || op.tunnel == "ssl" {
				scheme = "https"
			}
			hostport := urlHost
			if (scheme == "http" && op.port != 80) || (scheme == "https" && op.port != 443) {
				hostport = net.JoinHostPort(urlHost, strconv.Itoa(op.port))
			}
			acc.addHTTPService(db.AssetItem{
				Type:      "service",
				URL:       scheme + "://" + hostport,
				ServiceIP: ip,
			})
			continue
		}
		if op.svc != "" && (ip != "" || hostname != "") {
			acc.addOtherService(db.AssetItem{
				Type:        "service",
				Domain:      hostname,
				IP:          ip,
				Port:        op.port,
				ServiceName: op.svc,
			})
		}
	}
}

// ---- httpx -jsonl ----

type httpxRaw struct {
	URL           string   `json:"url"`
	StatusCode    *int     `json:"status_code"`
	ContentLength *int64   `json:"content_length"`
	Title         string   `json:"title"`
	Tech          []string `json:"tech"`
}

func parseHttpx(data []byte, res *Result) error {
	acc := newAccumulator(res)
	eachLine(data, res, func(line []byte) bool {
		var ev httpxRaw
		if json.Unmarshal(line, &ev) != nil {
			res.Skipped++
			return true
		}
		res.Events++
		if acc.full() {
			return false
		}
		u, _ := cleanURL(ev.URL)
		if u == "" {
			return true
		}
		acc.addHTTPService(db.AssetItem{
			Type:          "service",
			URL:           u,
			StatusCode:    ev.StatusCode,
			ContentLength: ev.ContentLength,
			PageTitle:     cleanText(ev.Title, 200),
			Technologies:  cleanTokenList(ev.Tech, 20, 40),
		})
		return true
	})
	return nil
}

// ---- nuclei -jsonl ----

type nucleiRaw struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	Type       string `json:"type"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

func parseNuclei(data []byte, res *Result) error {
	acc := newAccumulator(res)
	eachLine(data, res, func(line []byte) bool {
		var ev nucleiRaw
		if json.Unmarshal(line, &ev) != nil {
			res.Skipped++
			return true
		}
		res.Events++
		if acc.full() {
			return false
		}
		tmpl := cleanTemplateToken(ev.TemplateID)
		// Host asset: prefer the matched URL, then the host field.
		matchedURL, urlHost := cleanURL(ev.MatchedAt)
		host := urlHost
		if matchedURL != "" {
			acc.addHTTPService(db.AssetItem{Type: "service", URL: matchedURL})
		}
		if host == "" {
			host = cleanHost(ev.Host)
			if host == "" {
				if _, h, err := net.SplitHostPort(strings.TrimSpace(ev.Host)); err == nil {
					host = cleanHost(h)
				}
			}
			acc.addHost(host)
		}
		name := cleanText(ev.Info.Name, 120)
		if name == "" {
			name = tmpl
		}
		if name == "" {
			return true
		}
		evidence := matchedURL
		if evidence == "" {
			evidence = host
		}
		summary := "nuclei match"
		if tmpl != "" {
			summary = "nuclei template " + tmpl
		}
		if host != "" {
			summary += " on " + host
		}
		acc.addFinding(FindingItem{
			VulnClass: "scanner:nuclei",
			Name:      name,
			Severity:  normalizeSeverity(ev.Info.Severity),
			Summary:   summary,
			Evidence:  evidence,
			Host:      host,
		})
		return true
	})
	return nil
}