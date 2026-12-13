// Package egress implements the target gate's decision logic: given the
// operator-approved scope entries, decide whether the recording proxy may
// dial a host:port. Pure and dependency-free (the resolver is injected) so
// the policy is unit-testable without network or database.
//
// Enforcement point: the proxy authorizes every CONNECT / absolute-URI
// request before dialing (see traffic.SetGateFunc). Hostname approvals are
// checked against DNS resolutions too: addresses that must never be
// reached (loopback, link-local including cloud metadata, multicast,
// unspecified) are denied even when a broader approval would match, and a
// domain with no domain/suffix approval is allowed only when every
// resolved address is covered by an ip/cidr approval. Resolution failure
// fails closed.
//
// Known limitation (shared-proxy phase): the proxy library re-resolves the
// host when dialing, so a rebinding flip between the gate's resolution and
// the dial is not structurally impossible. Strict pinned-IP dialing lands
// with the per-task egress proxy; until then the gate authorizes by host
// and by resolved addresses at decision time.
package egress

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Entry is one approved allowance (mirrors db.EgressScopeEntry).
type Entry struct {
	Kind  string // domain | suffix | cidr | ip
	Value string
	Port  int // 0 = any
}

// Resolver returns the IP addresses a hostname resolves to.
type Resolver func(host string) ([]netip.Addr, error)

// DefaultResolver uses the system resolver.
func DefaultResolver(host string) ([]netip.Addr, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netipxFromNet(ip); ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func netipxFromNet(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice([]byte(ip))
	return a, ok
}

// NeverAllowedIP reports addresses the gate never dials, whatever scope
// says: loopback, link-local unicast (incl. 169.254.169.254 cloud
// metadata) and multicast, link-local/multicast IPv6, and unspecified.
func NeverAllowedIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast()
}

func portMatches(entryPort, port int) bool { return entryPort == 0 || entryPort == port }

// Decide applies the gate to one destination. allow=false comes with a
// human-readable reason suitable for the proxy's 403 body.
func Decide(entries []Entry, host string, port int, resolve Resolver) (allow bool, reason string) {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return false, "target gate: empty host"
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if NeverAllowedIP(ip) {
			return false, fmt.Sprintf("target gate: %s is a never-allowed address (loopback/link-local/metadata)", ip)
		}
		for _, e := range entries {
			if !portMatches(e.Port, port) {
				continue
			}
			switch e.Kind {
			case "ip":
				if a, err := netip.ParseAddr(e.Value); err == nil && a.Unmap() == ip {
					return true, ""
				}
			case "cidr":
				if p, err := netip.ParsePrefix(e.Value); err == nil && p.Contains(ip) {
					return true, ""
				}
			}
		}
		return false, fmt.Sprintf("target gate: %s is not in the approved egress scope", ip)
	}

	// Domain host.
	resolved, resErr := resolve(host)
	for _, a := range resolved {
		if NeverAllowedIP(a) {
			return false, fmt.Sprintf("target gate: %s resolves to a never-allowed address (%s)", host, a.Unmap())
		}
	}
	domainApproved := false
	for _, e := range entries {
		if !portMatches(e.Port, port) {
			continue
		}
		switch e.Kind {
		case "domain":
			if e.Value == host {
				domainApproved = true
			}
		case "suffix":
			suf := e.Value // ".example.com"
			if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
				domainApproved = true
			}
		}
	}
	if domainApproved {
		return true, ""
	}
	// No domain approval: allow only if every resolved address is covered
	// by an ip/cidr approval (operator approved the ranges, not the name).
	if resErr != nil || len(resolved) == 0 {
		return false, fmt.Sprintf("target gate: %s is not in the approved egress scope (and failed to resolve for range checks)", host)
	}
	for _, a := range resolved {
		a = a.Unmap()
		covered := false
		for _, e := range entries {
			if !portMatches(e.Port, port) {
				continue
			}
			switch e.Kind {
			case "ip":
				if ea, err := netip.ParseAddr(e.Value); err == nil && ea.Unmap() == a {
					covered = true
				}
			case "cidr":
				if p, err := netip.ParsePrefix(e.Value); err == nil && p.Contains(a) {
					covered = true
				}
			}
			if covered {
				break
			}
		}
		if !covered {
			return false, fmt.Sprintf("target gate: %s (%s) is not in the approved egress scope", host, a)
		}
	}
	return true, ""
}

// --- target candidate extraction ---------------------------------------------

// Candidate is a suggested scope entry extracted from free text.
type Candidate struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Port  int    `json:"port"`
}

var (
	cidrRe   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b`)
	urlRe    = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*)://([^\s/:?#@]+)(?::(\d{1,5}))?`)
	hostPort = regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+:(\d{2,5})\b`)
)

// ExtractCandidates pulls domain/ip/cidr candidates (with ports when a URL
// or host:port spells one out) from texts such as a task goal, its
// description, and known asset hosts. Output is deduplicated and sorted;
// never-allowed literals and bare IPs inside CIDRs are still returned —
// the operator decides, and approval-time normalization/never-list rules
// apply at the gate.
func ExtractCandidates(texts []string) []Candidate {
	found := map[string]Candidate{}
	add := func(kind, value string, port int) {
		value = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(value, ".")))
		if value == "" {
			return
		}
		key := fmt.Sprintf("%s|%s|%d", kind, value, port)
		found[key] = Candidate{Kind: kind, Value: value, Port: port}
	}
	for _, text := range texts {
		for _, m := range urlRe.FindAllStringSubmatch(text, -1) {
			host := m[2]
			port := 0
			if m[3] != "" {
				fmt.Sscanf(m[3], "%d", &port)
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				add("ip", ip.Unmap().String(), port)
			} else if domainRe.MatchString(host) {
				add("domain", host, port)
			}
		}
		var cidrSpans [][2]int
		for _, loc := range cidrRe.FindAllStringIndex(text, -1) {
			m := text[loc[0]:loc[1]]
			cidrSpans = append(cidrSpans, [2]int{loc[0], loc[1]})
			if p, err := netip.ParsePrefix(m); err == nil {
				add("cidr", p.Masked().String(), 0)
			}
		}
		inCIDR := func(start int) bool {
			for _, sp := range cidrSpans {
				if start >= sp[0] && start < sp[1] {
					return true
				}
			}
			return false
		}
		for _, loc := range ipRe.FindAllStringIndex(text, -1) {
			if inCIDR(loc[0]) {
				continue // the address part of a CIDR is not a separate IP candidate
			}
			m := text[loc[0]:loc[1]]
			if a, err := netip.ParseAddr(m); err == nil {
				add("ip", a.Unmap().String(), 0)
			}
		}
		for _, m := range domainRe.FindAllString(text, -1) {
			add("domain", m, 0)
		}
		for _, m := range hostPort.FindAllStringSubmatch(text, -1) {
			full := m[0]
			host := strings.TrimSuffix(full[:len(full)-len(m[1])-1], ".")
			var port int
			fmt.Sscanf(m[1], "%d", &port)
			if ip, err := netip.ParseAddr(host); err == nil {
				add("ip", ip.Unmap().String(), port)
			} else {
				add("domain", host, port)
			}
		}
	}
	out := make([]Candidate, 0, len(found))
	for _, c := range found {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Port < out[j].Port
	})
	return out
}
