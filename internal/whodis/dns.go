package whodis

import (
	"context"
	"net"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// DNSInfo holds resolved DNS records.
type DNSInfo struct {
	A      []string
	AAAA   []string
	NS     []string
	TXT    []string
	MX     []MXRecord
	CNAME  string
	RawDig string // verbatim `dig` output for reference
}

// MXRecord is a single mail exchanger.
type MXRecord struct {
	Host string
	Pref uint16
}

func gatherDNS(r *Report) {
	res := net.DefaultResolver
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ips, err := res.LookupIPAddr(ctx, r.Host)
	if err != nil {
		r.fail("DNS/A", err)
	}
	for _, ip := range ips {
		if v4 := ip.IP.To4(); v4 != nil {
			r.DNS.A = append(r.DNS.A, v4.String())
		} else {
			r.DNS.AAAA = append(r.DNS.AAAA, ip.IP.String())
		}
	}
	sort.Strings(r.DNS.A)
	sort.Strings(r.DNS.AAAA)

	if ns, err := res.LookupNS(ctx, r.Domain); err != nil {
		r.fail("DNS/NS", err)
	} else {
		for _, n := range ns {
			r.DNS.NS = append(r.DNS.NS, strings.TrimSuffix(n.Host, "."))
		}
		sort.Strings(r.DNS.NS)
	}

	if txt, err := res.LookupTXT(ctx, r.Host); err != nil {
		r.fail("DNS/TXT", err)
	} else {
		r.DNS.TXT = txt
	}

	if mx, err := res.LookupMX(ctx, r.Host); err != nil {
		r.fail("DNS/MX", err)
	} else {
		for _, m := range mx {
			host := strings.TrimSuffix(m.Host, ".")
			if host == "" {
				continue // "null MX" record — domain explicitly accepts no mail
			}
			r.DNS.MX = append(r.DNS.MX, MXRecord{Host: host, Pref: m.Pref})
		}
		sort.Slice(r.DNS.MX, func(i, j int) bool {
			return r.DNS.MX[i].Pref < r.DNS.MX[j].Pref
		})
	}

	if cname, err := res.LookupCNAME(ctx, r.Host); err == nil {
		cname = strings.TrimSuffix(cname, ".")
		if cname != r.Host {
			r.DNS.CNAME = cname
		}
	}

	r.DNS.RawDig = runDig(r.Host)
}

// runDig shells out to `dig` for verbatim output, as the spec allows. It is
// best-effort: if dig is missing the report simply omits the raw section.
func runDig(host string) string {
	dig, err := exec.LookPath("dig")
	if err != nil {
		return ""
	}
	args := []string{"+nocmd", "+noall", "+answer", "+authority", host,
		"A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dig, args...).Output()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return strings.TrimSpace(string(out))
}
