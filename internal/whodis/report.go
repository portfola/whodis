package whodis

import (
	"fmt"
	"strings"
	"time"
)

// renderMarkdown turns a gathered Report into the Markdown document.
func renderMarkdown(r *Report) string {
	var b strings.Builder
	w := func(format string, args ...interface{}) {
		fmt.Fprintf(&b, format, args...)
	}

	w("# Domain report: %s\n\n", r.Host)
	w("_Generated %s by whodis._\n\n", r.Generated.Format(time.RFC1123))
	if r.Host != r.Domain {
		w("Queried host `%s` (registrable domain `%s`).\n\n", r.Host, r.Domain)
	}

	renderSummary(w, r)
	renderDNS(w, r)
	renderRegistration(w, r)
	renderHosting(w, r)
	renderTLS(w, r)
	renderSite(w, r)
	renderErrors(w, r)

	w("\n---\n_Report is best-effort and based only on passively observed, "+
		"public data._\n")
	return b.String()
}

type writer func(string, ...interface{})

func renderSummary(w writer, r *Report) {
	w("## Summary\n\n")
	row := func(k, v string) {
		if v == "" {
			v = "_unknown_"
		}
		w("| %s | %s |\n", k, v)
	}
	w("| Field | Value |\n|---|---|\n")
	row("Registrar", r.Registration.Registrar)
	row("Registered", r.Registration.Created)
	row("Expires", r.Registration.Expires)
	row("Website host", r.Hosting.WebsiteHost)
	row("Email service", r.Hosting.EmailService)
	if len(r.Site.CMS) == 0 && r.Site.Challenged {
		row("CMS", "_undetermined (homepage blocked by bot challenge)_")
	} else {
		row("CMS", strings.Join(r.Site.CMS, ", "))
	}
	if r.Site.CiviCRM {
		row("CiviCRM", "detected")
	}
	w("\n")
}

func renderDNS(w writer, r *Report) {
	d := r.DNS
	w("## DNS\n\n")
	list(w, "A", d.A)
	list(w, "AAAA", d.AAAA)
	list(w, "NS", d.NS)
	if d.CNAME != "" {
		w("- **CNAME:** %s\n", d.CNAME)
	}
	if len(d.MX) > 0 {
		w("- **MX:**\n")
		for _, m := range d.MX {
			w("  - `%d` %s\n", m.Pref, m.Host)
		}
	}
	if len(d.TXT) > 0 {
		w("- **TXT:**\n")
		for _, t := range d.TXT {
			w("  - `%s`\n", t)
		}
	}
	w("\n")
	if d.RawDig != "" {
		w("<details><summary>Raw dig output</summary>\n\n```\n%s\n```\n</details>\n\n", d.RawDig)
	}
}

func renderRegistration(w writer, r *Report) {
	reg := r.Registration
	w("## Registration\n\n")
	if reg.Source != "" {
		w("_Source: %s_\n\n", reg.Source)
	}
	field(w, "Registrar", reg.Registrar)
	field(w, "Created", reg.Created)
	field(w, "Updated", reg.Updated)
	field(w, "Expires", reg.Expires)
	if len(reg.Statuses) > 0 {
		w("- **Status:** %s\n", strings.Join(dedupe(reg.Statuses), ", "))
	}
	if len(reg.Contacts) > 0 {
		w("- **Contacts:**\n")
		for _, c := range reg.Contacts {
			parts := []string{}
			if c.Name != "" {
				parts = append(parts, c.Name)
			}
			if c.Org != "" && c.Org != c.Name {
				parts = append(parts, c.Org)
			}
			val := strings.Join(parts, " / ")
			if val == "" {
				val = "_redacted_"
			}
			w("  - %s: %s\n", c.Role, val)
		}
	} else {
		w("- _No contact details available (commonly redacted post-GDPR)._\n")
	}
	w("\n")
	if reg.RawWhois != "" {
		w("<details><summary>Raw whois output</summary>\n\n```\n%s\n```\n</details>\n\n", reg.RawWhois)
	}
}

func renderHosting(w writer, r *Report) {
	h := r.Hosting
	w("## Hosting & infrastructure\n\n")
	field(w, "Inferred website host", h.WebsiteHost)
	field(w, "Inferred email service", h.EmailService)
	if len(h.IPs) > 0 {
		w("\n| IP | Reverse DNS | ASN | Organisation | CC |\n")
		w("|---|---|---|---|---|\n")
		for _, ip := range h.IPs {
			w("| %s | %s | %s | %s | %s |\n",
				cell(ip.IP), cell(ip.PTR), cell(ip.ASN), cell(ip.ASName), cell(ip.Country))
		}
	}
	w("\n")
}

func renderTLS(w writer, r *Report) {
	t := r.TLS
	w("## TLS certificate\n\n")
	if !t.Served {
		w("_No TLS certificate retrieved._\n\n")
		return
	}
	field(w, "Issuer", t.Issuer)
	field(w, "Subject", t.Subject)
	w("- **Valid:** %s → %s\n", t.NotBefore.Format("2006-01-02"), t.NotAfter.Format("2006-01-02"))
	if d := time.Until(t.NotAfter); d > 0 {
		w("- **Expires in:** %d days\n", int(d.Hours()/24))
	} else {
		w("- **Expired**\n")
	}
	if len(t.DNSNames) > 0 {
		w("- **SAN:** %s\n", strings.Join(t.DNSNames, ", "))
	}
	if t.VerifyError != "" {
		w("- **Verification:** failed — `%s`\n", t.VerifyError)
	} else {
		w("- **Verification:** passed\n")
	}
	w("\n")
}

func renderSite(w writer, r *Report) {
	s := r.Site
	w("## Website fingerprint\n\n")
	if !s.Reachable {
		w("_Homepage could not be reached._\n\n")
		return
	}
	w("- **Final URL:** %s\n", s.FinalURL)
	w("- **HTTP status:** %d\n", s.Status)
	field(w, "Server", s.Server)
	field(w, "X-Powered-By", s.PoweredBy)
	if s.Challenged {
		w("\n> ⚠️ **Homepage blocked by a %s.** The response was an anti-bot "+
			"interstitial, not the real site, so CMS and tech detection below "+
			"reflect the challenge page and are unreliable. Inspect the site "+
			"manually in a browser.\n\n", s.ChallengeNote)
	}
	if len(s.CMS) > 0 {
		w("- **CMS:** %s\n", strings.Join(s.CMS, ", "))
	} else if s.Challenged {
		w("- **CMS:** _undetermined — homepage blocked by bot challenge_\n")
	} else {
		w("- **CMS:** _none detected_\n")
	}
	w("- **CiviCRM:** %s\n", yesNo(s.CiviCRM))
	if len(s.Tech) > 0 {
		w("- **Tech detected:** %s\n", strings.Join(s.Tech, ", "))
	}
	if len(s.SecurityHeaders) > 0 {
		w("- **Security headers present:**\n")
		for h, v := range s.SecurityHeaders {
			w("  - `%s`: %s\n", h, v)
		}
	}
	if len(s.MissingSecurity) > 0 {
		w("- **Security headers missing:** %s\n", strings.Join(s.MissingSecurity, ", "))
	}
	w("\n")
	if s.RobotsTxt != "" {
		w("<details><summary>robots.txt</summary>\n\n```\n%s\n```\n</details>\n\n", s.RobotsTxt)
	}
	if s.Sitemap != "" {
		w("<details><summary>sitemap.xml</summary>\n\n```\n%s\n```\n</details>\n\n", s.Sitemap)
	}
}

func renderErrors(w writer, r *Report) {
	if len(r.Errors) == 0 {
		return
	}
	w("## Lookup failures\n\n")
	w("_These lookups failed; the rest of the report is unaffected._\n\n")
	for _, e := range r.Errors {
		w("- **%s:** %s\n", e.Section, e.Err)
	}
	w("\n")
}

// --- small helpers ---

func list(w writer, label string, items []string) {
	if len(items) == 0 {
		return
	}
	w("- **%s:** %s\n", label, strings.Join(items, ", "))
}

func field(w writer, label, val string) {
	if val == "" {
		return
	}
	w("- **%s:** %s\n", label, val)
}

func cell(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "detected"
	}
	return "not detected"
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
