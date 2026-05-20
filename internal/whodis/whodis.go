// Package whodis gathers public information about a domain and writes a
// Markdown report. It is designed to be run once per domain, locally.
package whodis

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Report holds everything gathered about a host.
type Report struct {
	Input        string    // raw argument the user passed
	Host         string    // host actually queried (may be a subdomain)
	Domain       string    // registrable domain used for WHOIS/RDAP
	Generated    time.Time
	DNS          DNSInfo
	Registration RegInfo
	Hosting      HostingInfo
	TLS          TLSInfo
	Site         SiteInfo
	Errors       []SectionError
}

// SectionError records a non-fatal failure so the run can continue.
type SectionError struct {
	Section string
	Err     string
}

func (r *Report) fail(section string, err error) {
	if err == nil {
		return
	}
	r.Errors = append(r.Errors, SectionError{Section: section, Err: err.Error()})
}

// Run gathers information about input and writes a Markdown report to the
// current working directory. It returns the path written.
func Run(input string) (string, error) {
	host, domain, err := normalize(input)
	if err != nil {
		return "", err
	}

	r := &Report{
		Input:     input,
		Host:      host,
		Domain:    domain,
		Generated: time.Now(),
	}

	c := openCache()
	collect(r, c)

	md := renderMarkdown(r)
	if err := os.MkdirAll("reports", 0o755); err != nil {
		return "", fmt.Errorf("creating reports directory: %w", err)
	}
	path := filepath.Join("reports", fmt.Sprintf("whodis-%s.md", strings.ReplaceAll(host, ":", "_")))
	if err := os.WriteFile(path, []byte(md), 0o644); err != nil {
		return "", fmt.Errorf("writing report: %w", err)
	}
	return path, nil
}

// normalize accepts a bare host, a host:port, or a full URL and returns the
// host to query plus the registrable domain to use for WHOIS/RDAP.
func normalize(input string) (host, domain string, err error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", "", fmt.Errorf("empty domain")
	}
	if strings.Contains(s, "://") {
		u, perr := url.Parse(s)
		if perr != nil {
			return "", "", fmt.Errorf("parsing %q: %w", input, perr)
		}
		s = u.Host
	}
	// drop any path, port, userinfo, trailing dot
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || !strings.Contains(s, ".") {
		return "", "", fmt.Errorf("not a valid domain: %q", input)
	}
	return s, registrableDomain(s), nil
}

// multiTLDs are second-level suffixes that behave like a TLD, so the
// registrable domain needs three labels rather than two.
var multiTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "me.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "co.nz": true, "org.nz": true,
	"com.br": true, "co.za": true, "co.jp": true, "co.in": true, "com.mx": true,
}

// registrableDomain trims a host down to the domain that WHOIS/RDAP expects.
func registrableDomain(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	lastTwo := strings.Join(labels[len(labels)-2:], ".")
	if multiTLDs[lastTwo] && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return lastTwo
}
