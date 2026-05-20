package whodis

import (
	"bufio"
	"context"
	"net"
	"sort"
	"strings"
	"time"
)

// HostingInfo describes where the domain's servers and mail live.
type HostingInfo struct {
	IPs          []IPInfo
	WebsiteHost  string // inferred from A-record IP ownership
	EmailService string // inferred from MX records
}

// IPInfo is one resolved address and what is known about it.
type IPInfo struct {
	IP      string
	PTR     string // reverse DNS
	ASN     string
	ASName  string
	Country string
	Prefix  string
}

func gatherHosting(r *Report) {
	res := net.DefaultResolver
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	all := append(append([]string{}, r.DNS.A...), r.DNS.AAAA...)
	for _, ip := range all {
		info := IPInfo{IP: ip}
		if names, err := res.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
			info.PTR = strings.TrimSuffix(names[0], ".")
		}
		if asn, err := cymruLookup(ip); err == nil {
			info.ASN, info.ASName = asn.asn, asn.name
			info.Country, info.Prefix = asn.country, asn.prefix
		}
		r.Hosting.IPs = append(r.Hosting.IPs, info)
	}

	if len(r.Hosting.IPs) > 0 {
		r.Hosting.WebsiteHost = inferHost(r.Hosting.IPs[0])
	} else {
		r.fail("Hosting", errNoAddresses)
	}

	r.Hosting.EmailService = inferEmailService(r.DNS.MX)
}

var errNoAddresses = simpleErr("no IP addresses resolved")

type simpleErr string

func (e simpleErr) Error() string { return string(e) }

// inferHost picks the most human-meaningful label for who hosts the site.
func inferHost(ip IPInfo) string {
	if ip.ASName != "" {
		return ip.ASName
	}
	if ip.PTR != "" {
		return ip.PTR
	}
	return ""
}

type cymruResult struct {
	asn, name, country, prefix string
}

// cymruLookup queries Team Cymru's WHOIS service for the ASN owning an IP.
func cymruLookup(ip string) (cymruResult, error) {
	d := net.Dialer{Timeout: 8 * time.Second}
	conn, err := d.Dial("tcp", "whois.cymru.com:43")
	if err != nil {
		return cymruResult{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))

	if _, err := conn.Write([]byte(" -v " + ip + "\r\n")); err != nil {
		return cymruResult{}, err
	}

	var dataLine string
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "AS ") || strings.HasPrefix(line, "Bulk") {
			continue // header
		}
		if strings.TrimSpace(line) != "" {
			dataLine = line
		}
	}
	if dataLine == "" {
		return cymruResult{}, simpleErr("no Cymru data")
	}

	// AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
	parts := strings.Split(dataLine, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	var res cymruResult
	if len(parts) > 0 {
		res.asn = "AS" + parts[0]
	}
	if len(parts) > 2 {
		res.prefix = parts[2]
	}
	if len(parts) > 3 {
		res.country = parts[3]
	}
	if len(parts) > 6 {
		res.name = parts[6]
	}
	return res, nil
}

// emailProviders maps a recognisable MX-host substring to a service name.
var emailProviders = []struct{ match, name string }{
	{"google.com", "Google Workspace"},
	{"googlemail.com", "Google Workspace"},
	{"outlook.com", "Microsoft 365"},
	{"protection.outlook.com", "Microsoft 365"},
	{"mail.protection.outlook.com", "Microsoft 365"},
	{"pphosted.com", "Proofpoint"},
	{"mimecast.com", "Mimecast"},
	{"messagingengine.com", "Fastmail"},
	{"zoho.com", "Zoho Mail"},
	{"icloud.com", "iCloud Mail"},
	{"secureserver.net", "GoDaddy Email"},
	{"hostinger.com", "Hostinger Email"},
	{"amazonaws.com", "Amazon SES/WorkMail"},
}

func inferEmailService(mx []MXRecord) string {
	seen := map[string]bool{}
	var found []string
	for _, m := range mx {
		host := strings.ToLower(m.Host)
		for _, p := range emailProviders {
			if strings.Contains(host, p.match) && !seen[p.name] {
				seen[p.name] = true
				found = append(found, p.name)
			}
		}
	}
	sort.Strings(found)
	return strings.Join(found, ", ")
}
