package whodis

import (
	"net/http"
	"regexp"
	"strings"
)

// fingerprint inspects the homepage headers and HTML to passively identify the
// CMS, CiviCRM, and other technologies. It probes no extra paths, so results
// are best-effort.
func fingerprint(s *SiteInfo, header http.Header, body string) {
	lowerBody := strings.ToLower(body)
	generator := metaGenerator(body)
	hdrGen := header.Get("X-Generator")
	powered := strings.ToLower(header.Get("X-Powered-By"))

	for _, rule := range cmsRules {
		if rule.match(lowerBody, generator, hdrGen) {
			s.CMS = appendUnique(s.CMS, rule.name)
		}
	}

	if strings.Contains(lowerBody, "civicrm/") ||
		strings.Contains(lowerBody, "civicrm-") ||
		strings.Contains(lowerBody, "/sites/all/modules/civicrm") {
		s.CiviCRM = true
	}

	for _, t := range techRules {
		if strings.Contains(lowerBody, t.needle) {
			s.Tech = appendUnique(s.Tech, t.name)
		}
	}
	if strings.Contains(powered, "php") {
		s.Tech = appendUnique(s.Tech, "PHP")
	}
	if strings.Contains(powered, "asp.net") {
		s.Tech = appendUnique(s.Tech, "ASP.NET")
	}
	if header.Get("X-Drupal-Cache") != "" || header.Get("X-Drupal-Dynamic-Cache") != "" {
		s.CMS = appendUnique(s.CMS, "Drupal")
	}
	if cf := header.Get("CF-RAY"); cf != "" {
		s.Tech = appendUnique(s.Tech, "Cloudflare")
	}
}

type cmsRule struct {
	name        string
	bodyNeedles []string // any match
	generator   string   // case-insensitive prefix of <meta generator>
}

func (r cmsRule) match(lowerBody, metaGen, hdrGen string) bool {
	if r.generator != "" {
		g := strings.ToLower(r.generator)
		if strings.HasPrefix(strings.ToLower(metaGen), g) ||
			strings.HasPrefix(strings.ToLower(hdrGen), g) {
			return true
		}
	}
	for _, n := range r.bodyNeedles {
		if strings.Contains(lowerBody, n) {
			return true
		}
	}
	return false
}

// cmsRules are the inline fingerprint rules (no external database, per spec).
var cmsRules = []cmsRule{
	{name: "WordPress", generator: "wordpress",
		bodyNeedles: []string{"/wp-content/", "/wp-includes/", "wp-json"}},
	{name: "Drupal", generator: "drupal",
		bodyNeedles: []string{"/sites/default/files", "/sites/all/", "drupal-settings-json"}},
	{name: "Joomla", generator: "joomla",
		bodyNeedles: []string{"/media/jui/", "com_content", "/templates/joomla"}},
	{name: "Shopify", bodyNeedles: []string{"cdn.shopify.com", "shopify-section"}},
	{name: "Wix", generator: "wix", bodyNeedles: []string{"static.wixstatic.com"}},
	{name: "Squarespace", generator: "squarespace",
		bodyNeedles: []string{"static1.squarespace.com", "squarespace-cdn"}},
	{name: "Ghost", generator: "ghost", bodyNeedles: []string{"/ghost/"}},
	{name: "TYPO3", generator: "typo3", bodyNeedles: []string{"typo3temp/", "typo3conf/"}},
	{name: "HubSpot CMS", bodyNeedles: []string{"hs-scripts.com", "hubspot"}},
	{name: "Webflow", generator: "webflow", bodyNeedles: []string{"assets.website-files.com"}},
}

type techRule struct{ needle, name string }

var techRules = []techRule{
	{"react", "React"},
	{"data-reactroot", "React"},
	{"vue.js", "Vue.js"},
	{"ng-version", "Angular"},
	{"jquery", "jQuery"},
	{"bootstrap", "Bootstrap"},
	{"gtag(", "Google Analytics"},
	{"googletagmanager.com", "Google Tag Manager"},
	{"fonts.googleapis.com", "Google Fonts"},
	{"_next/static", "Next.js"},
	{"__nuxt", "Nuxt"},
	{"elementor", "Elementor"},
}

var metaGenRe = regexp.MustCompile(
	`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)

func metaGenerator(body string) string {
	m := metaGenRe.FindStringSubmatch(body)
	if len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func appendUnique(s []string, v string) []string {
	for _, e := range s {
		if e == v {
			return s
		}
	}
	return append(s, v)
}
