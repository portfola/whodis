# Who Dis

A single command for learning everything one reasonably can about a domain name.

`whodis` gathers public information about a domain — DNS, registration, hosting,
TLS, and a passive website fingerprint — and writes it all to a single Markdown
report. It is built for software development companies vetting new inbound leads.

## Install

Requires Go 1.18+ and the `dig` and `whois` command-line tools.

```sh
go build -o whodis ./cmd/whodis
```

## Usage

```sh
./whodis example.com
```

Accepts a bare domain, a subdomain, a `host:port`, or a full URL. The report is
written to a `reports/` directory in the current directory as
`reports/whodis-<host>.md`. Run it once per domain.

```sh
./whodis https://www.example.com/some/path   # also fine
```

## What the report covers

- **DNS** — A, AAAA, NS, TXT, MX, CNAME records, plus raw `dig` output
- **Registration** — registrar, key dates, status, and any available contacts
  (RDAP first, `whois` as a fallback; raw `whois` text included)
- **Hosting** — resolved IPs with reverse DNS, ASN and owning organisation, plus
  the inferred website host and email service
- **TLS** — certificate issuer, validity dates, and Subject Alternative Names
- **Website fingerprint** — CMS (WordPress, Drupal, …), CiviCRM, detected tech,
  HTTP security headers, and `robots.txt` / `sitemap.xml`. If the homepage is
  behind an anti-bot challenge (e.g. Cloudflare), the report flags it and notes
  that fingerprint results are unreliable rather than reporting a false negative

## Design notes

- **Passive only.** `whodis` never probes well-known paths. All fingerprinting
  is done from DNS, the TLS certificate, and the homepage response, so runs are
  unlikely to alarm the target. Detection is therefore best-effort.
- **Resilient.** If any lookup fails, the failure is recorded in the report and
  the run continues.
- **Local use.** Results from rate-limited WHOIS/RDAP servers are cached for one
  hour in a `.whodis-cache/` directory next to the report.
