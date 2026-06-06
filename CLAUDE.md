# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`whodis` is a Go CLI that gathers public information about a domain and writes a
single Markdown report. It is designed to be run once per domain, locally — aimed
at software development companies vetting new inbound leads.

## Commands

- Build: `go build ./...`
- Vet: `go vet ./...`
- Run: `go run ./cmd/whodis <domain-or-url>` (writes `reports/whodis-<host>.md`, creating `reports/` in the cwd)
- Build a binary: `go build -o whodis ./cmd/whodis`

There is no test suite yet. The Go version is 1.18 (`go.mod`); there are no
external module dependencies — keep it that way unless there is a strong reason.

## Architecture

The CLI in `cmd/whodis/main.go` is a thin shell; all logic lives in the
`internal/whodis` package.

`whodis.Run` is the entry point: it normalizes the input, runs `collect`, renders
Markdown, and writes the file. The flow is one orchestrator (`collect.go`) calling
five independent `gather*` functions, each in its own file:

- `dns.go` — A/AAAA/NS/TXT/MX/CNAME via the stdlib resolver; raw `dig` output
- `registration.go` — RDAP (structured JSON, primary) with `whois` fallback
- `hosting.go` — reverse DNS, ASN/org via Team Cymru WHOIS, email-service guess
- `tls.go` — certificate metadata from a `:443` handshake
- `site.go` — homepage fetch, security headers, robots.txt/sitemap.xml; flags
  anti-bot interstitials (e.g. Cloudflare challenge) via `detectChallenge` so the
  report can warn that fingerprint results are unreliable
- `fingerprint.go` — CMS/CiviCRM/tech detection from `site.go`'s data

`report.go` renders the gathered `Report` struct to Markdown.

### Conventions that matter

- **Never abort the run.** Each `gather*` step records failures via `Report.fail`
  and continues; failures surface in a "Lookup failures" report section. Do not
  return errors that stop collection.
- **Passive detection only.** Fingerprinting reads DNS, TLS certs, and the
  homepage response. Do NOT add well-known-path probes (`/wp-login.php`,
  `/user/login`, etc.) — this is a deliberate spec constraint.
- **No fingerprint database.** CMS/tech rules are inline in `fingerprint.go`
  (`cmsRules`, `techRules`). Add entries there; do not introduce an external or
  generated ruleset.
- **`Host` vs `Domain`.** `Report.Host` is the exact host queried; `Report.Domain`
  is the registrable domain used for WHOIS/RDAP. `registrableDomain` in
  `whodis.go` carries a small `multiTLDs` map for suffixes like `co.uk`.
- **Cache scope.** The `.whodis-cache/` directory (1-hour TTL) caches WHOIS/RDAP
  responses only — those servers rate-limit hard. Do not cache DNS/HTTP/TLS.
- **Shelling out** is limited to `dig` and `whois`, and only for verbatim text
  included in the report. Structured data comes from stdlib / native lookups.
