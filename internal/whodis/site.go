package whodis

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const userAgent = "whodis/0.1 (+domain reconnaissance)"

// securityHeaders are the response headers worth reporting on.
var securityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// SiteInfo holds everything learned from the homepage response.
type SiteInfo struct {
	Reachable       bool
	FinalURL        string
	Status          int
	Server          string
	PoweredBy       string
	SecurityHeaders map[string]string // present headers only
	MissingSecurity []string
	Challenged      bool   // homepage was an anti-bot interstitial, not real content
	ChallengeNote   string // human description of the challenge, when Challenged
	CMS             []string
	CiviCRM         bool
	Tech            []string
	RobotsTxt       string
	Sitemap         string
}

func gatherSite(r *Report) {
	r.Site.SecurityHeaders = map[string]string{}

	resp, body, err := fetch("https://" + r.Host + "/")
	if err != nil {
		// Fall back to plain HTTP before giving up.
		resp, body, err = fetch("http://" + r.Host + "/")
		if err != nil {
			r.fail("Site", fmt.Errorf("fetching homepage: %w", err))
			return
		}
	}

	r.Site.Reachable = true
	r.Site.Status = resp.StatusCode
	if resp.Request != nil && resp.Request.URL != nil {
		r.Site.FinalURL = resp.Request.URL.String()
	}
	r.Site.Server = resp.Header.Get("Server")
	r.Site.PoweredBy = resp.Header.Get("X-Powered-By")

	if blocked, note := detectChallenge(resp, body); blocked {
		r.Site.Challenged = true
		r.Site.ChallengeNote = note
	}

	for _, h := range securityHeaders {
		if v := resp.Header.Get(h); v != "" {
			r.Site.SecurityHeaders[h] = v
		} else {
			r.Site.MissingSecurity = append(r.Site.MissingSecurity, h)
		}
	}

	fingerprint(&r.Site, resp.Header, body)

	if resp, robots, err := fetch("https://" + r.Host + "/robots.txt"); err == nil {
		if servedAs(resp, "text/plain") {
			r.Site.RobotsTxt = snippet(robots, 1500)
		}
	}
	if resp, sm, err := fetch("https://" + r.Host + "/sitemap.xml"); err == nil {
		if servedAs(resp, "xml") {
			r.Site.Sitemap = snippet(sm, 1500)
		}
	}
}

// detectChallenge reports whether the response is an anti-bot interstitial
// (e.g. Cloudflare's "managed challenge") rather than the real homepage. Such
// pages carry none of the site's own markup, so any CMS/tech fingerprint drawn
// from them is meaningless. Detection is passive — it only inspects the
// response we already fetched.
func detectChallenge(resp *http.Response, body string) (bool, string) {
	// Cloudflare flags mitigated requests explicitly.
	if strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") {
		return true, "Cloudflare bot challenge"
	}

	lower := strings.ToLower(body)
	server := strings.ToLower(resp.Header.Get("Server"))
	gateStatus := resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusServiceUnavailable
	if gateStatus && strings.Contains(server, "cloudflare") &&
		(strings.Contains(lower, "cdn-cgi/challenge-platform") ||
			strings.Contains(lower, "_cf_chl_opt") ||
			strings.Contains(lower, "just a moment")) {
		return true, "Cloudflare bot challenge"
	}
	return false, ""
}

// servedAs reports whether resp is HTTP 200 with the expected content type.
// Many servers answer unknown paths with the HTML homepage, so checking the
// type avoids recording those false positives.
func servedAs(resp *http.Response, wantType string) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), wantType)
}

// fetch performs a GET, follows redirects, and returns the response plus a
// size-limited body.
func fetch(url string) (*http.Response, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", userAgent)

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp, "", err
	}
	return resp, string(data), nil
}

func snippet(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max] + "\n... (truncated)"
	}
	return s
}
