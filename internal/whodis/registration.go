package whodis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// RegInfo holds domain registration details.
type RegInfo struct {
	Source    string // "RDAP" or "WHOIS"
	Registrar string
	Created   string
	Updated   string
	Expires   string
	Statuses  []string
	Contacts  []Contact
	RawWhois  string // verbatim `whois` output for reference
}

// Contact is a registration contact. Post-GDPR these are usually redacted,
// but the role and any registrar/privacy-service name still carry signal.
type Contact struct {
	Role string // registrant, administrative, technical, ...
	Name string
	Org  string
}

func gatherRegistration(r *Report, c *cache) {
	if err := rdapLookup(r, c); err != nil {
		r.fail("Registration/RDAP", err)
	}
	// WHOIS always runs: it provides the verbatim text users expect, and
	// fills the structured fields when RDAP returned nothing.
	whoisLookup(r, c)
}

// --- RDAP ---

type rdapDomain struct {
	Status   []string     `json:"status"`
	Events   []rdapEvent  `json:"events"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapEntity struct {
	Roles      []string        `json:"roles"`
	VcardArray []interface{}   `json:"vcardArray"`
	PublicIDs  []rdapPublicID  `json:"publicIds"`
	Entities   []rdapEntity    `json:"entities"`
}

type rdapPublicID struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

func rdapLookup(r *Report, c *cache) error {
	key := "rdap-" + r.Domain + ".json"
	var body []byte
	if cached, ok := c.get(key); ok {
		body = cached
	} else {
		fetched, err := httpGetBytes("https://rdap.org/domain/" + r.Domain)
		if err != nil {
			return err
		}
		body = fetched
		c.put(key, body)
	}

	var d rdapDomain
	if err := json.Unmarshal(body, &d); err != nil {
		return fmt.Errorf("parsing RDAP response: %w", err)
	}

	r.Registration.Source = "RDAP"
	r.Registration.Statuses = d.Status
	for _, e := range d.Events {
		switch strings.ToLower(e.Action) {
		case "registration":
			r.Registration.Created = e.Date
		case "last changed", "last update of rdap database":
			if r.Registration.Updated == "" {
				r.Registration.Updated = e.Date
			}
		case "expiration":
			r.Registration.Expires = e.Date
		}
	}
	collectEntities(r, d.Entities)
	return nil
}

func collectEntities(r *Report, entities []rdapEntity) {
	for _, e := range entities {
		name, org := vcardNameOrg(e.VcardArray)
		for _, role := range e.Roles {
			if role == "registrar" {
				if name != "" {
					r.Registration.Registrar = name
				} else if org != "" {
					r.Registration.Registrar = org
				}
				for _, pid := range e.PublicIDs {
					if strings.Contains(strings.ToLower(pid.Type), "iana") &&
						r.Registration.Registrar == "" {
						r.Registration.Registrar = "IANA ID " + pid.Identifier
					}
				}
				continue
			}
			if name != "" || org != "" {
				r.Registration.Contacts = append(r.Registration.Contacts, Contact{
					Role: role, Name: name, Org: org,
				})
			}
		}
		collectEntities(r, e.Entities) // registrar often nests its abuse contact
	}
}

// vcardNameOrg pulls the fn and org fields out of a jCard array, which has the
// shape ["vcard", [ [name, params, type, value], ... ]].
func vcardNameOrg(vcard []interface{}) (name, org string) {
	if len(vcard) < 2 {
		return "", ""
	}
	props, ok := vcard[1].([]interface{})
	if !ok {
		return "", ""
	}
	for _, p := range props {
		entry, ok := p.([]interface{})
		if !ok || len(entry) < 4 {
			continue
		}
		key, _ := entry[0].(string)
		val, _ := entry[3].(string)
		switch key {
		case "fn":
			name = val
		case "org":
			org = val
		}
	}
	return name, org
}

// --- WHOIS ---

func whoisLookup(r *Report, c *cache) {
	whois, err := exec.LookPath("whois")
	if err != nil {
		r.fail("Registration/WHOIS", fmt.Errorf("whois command not found"))
		return
	}

	key := "whois-" + r.Domain + ".txt"
	var out []byte
	if cached, ok := c.get(key); ok {
		out = cached
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		fetched, err := exec.CommandContext(ctx, whois, r.Domain).Output()
		if err != nil && len(fetched) == 0 {
			r.fail("Registration/WHOIS", err)
			return
		}
		out = fetched
		c.put(key, out)
	}

	r.Registration.RawWhois = strings.TrimSpace(string(out))
	if r.Registration.Source == "" {
		r.Registration.Source = "WHOIS"
		parseWhois(r)
	}
}

// parseWhois extracts structured fields from raw WHOIS text as a fallback when
// RDAP gave nothing. WHOIS formats vary, so this is best-effort.
func parseWhois(r *Report) {
	for _, line := range strings.Split(r.Registration.RawWhois, "\n") {
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		switch {
		case k == "registrar" && r.Registration.Registrar == "":
			r.Registration.Registrar = v
		case strings.Contains(k, "creation date"), k == "created", strings.Contains(k, "registered on"):
			if r.Registration.Created == "" {
				r.Registration.Created = v
			}
		case strings.Contains(k, "updated date"), k == "last modified":
			if r.Registration.Updated == "" {
				r.Registration.Updated = v
			}
		case strings.Contains(k, "expir"):
			if r.Registration.Expires == "" {
				r.Registration.Expires = v
			}
		case k == "domain status", k == "status":
			r.Registration.Statuses = append(r.Registration.Statuses, v)
		case k == "registrant organization", k == "registrant name":
			r.Registration.Contacts = append(r.Registration.Contacts,
				Contact{Role: "registrant", Org: v})
		}
	}
}

func splitKV(line string) (key, val string, ok bool) {
	i := strings.Index(line, ":")
	if i < 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(line[:i]))
	val = strings.TrimSpace(line[i+1:])
	if key == "" || val == "" {
		return "", "", false
	}
	return key, val, true
}

// httpGetBytes is a small JSON-friendly GET used for RDAP.
func httpGetBytes(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RDAP returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
