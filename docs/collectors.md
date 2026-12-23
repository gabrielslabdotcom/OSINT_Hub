# Sources and correlation rules

## What each mode runs

| Mode | You provide | What runs |
|------|-------------|-----------|
| `domain` | An organization's domain | DNS, certificates, registration, subdomains, exposed services, code search, mailboxes, breaches, leaks, IP reputation, and known-exploited CVEs |
| `people` | Email addresses or usernames, with an optional domain | User Scanner, breach checks, and phone lookups. Hunter and Tomba also run when you add a domain. |
| `both` | A domain, with optional email addresses or usernames | Everything in `domain`, then User Scanner on your seeds and the mailboxes it found |
| `email` | A raw message or its headers | Delivery details and links, then DNS, registration, certificates, subdomains, exposed services, sending IP reputation, link scans, and redirects |

For a subdomain such as `www.corp.example`, most sources search the parent domain, `corp.example`. IP addresses and public suffixes such as `co.uk` or `github.io` are rejected as targets.

Scan depth applies to `people` and `both`: `quick` checks a small set of platforms, `standard` is the default, and `full` is slower and noisier.

Email mode looks up at most three sending IP addresses and three links per message.

## Sources

| Source | Key | What it returns |
|--------|-----|-----------------|
| `dns` | none | A, AAAA, MX, TXT, NS, and CNAME records, then discovered names |
| `mail_auth` | none | SPF and DMARC records |
| `rdap` | none | Domain registration, registrar, and name servers |
| `crtsh` | none | Certificates from public transparency logs |
| `kev` | none | CISA's catalog of known-exploited vulnerabilities |
| `github` | `GITHUB_TOKEN` | Public code that mentions the domain |
| `shodan` | `SHODAN_API_KEY` | Internet-facing hosts and services |
| `censys` | `CENSYS_API_TOKEN`, or the legacy ID and secret | Hosts and certificates |
| `securitytrails` | `SECURITYTRAILS_API_KEY` | Subdomains |
| `pdcp` | `PDCP_API_KEY` | Subdomains from Chaos, then associated domains |
| `virustotal` | `VIRUSTOTAL_API_KEY` | Domain reputation and subdomains, plus link reports in Email mode |
| `urlscan` | `URLSCAN_API_KEY` | Past page scans, plus new private scans of links in Email mode |
| `leakix` | `LEAKIX_API_KEY` | Leak events. The leaked contents are not stored. |
| `hunter` | `HUNTER_API_KEY` | Published mailboxes |
| `tomba` | `TOMBA_API_KEY` and `TOMBA_SECRET` | Published mailboxes |
| `phone_enrich` | Tomba or Hunter | Phone numbers for the highest-ranked mailboxes |
| `hibp` | `HIBP_API_KEY` | Known breaches for the mailboxes found |
| `ipinfo` | `IPINFO_TOKEN` | Organization and network for IP addresses |
| `greynoise` | `GREYNOISE_API_KEY` | Background-noise context for IP addresses |
| `abuseipdb` | `ABUSEIPDB_API_KEY` | Abuse reports for IP addresses |
| `user_scanner` | the `people` extra | Platforms where an email address or username may have an account |

There is no LinkedIn scraper.

## Correlation rules

These rules run before any AI analysis and write to `correlations.json`.

| Rule | What it connects |
|------|------------------|
| Hostnames in code | GitHub results that mention a discovered hostname or certificate name |
| DNS and hosts | DNS addresses that match a scanned host, with shared or CDN addresses called out |
| Exposed tools | Admin tools, VPNs, and sensitive ports, such as Jenkins, Grafana, and RDP |
| Known-exploited CVEs | Services that match CISA's catalog |
| Expired certificates | Certificates past their expiry date |
| Mail authentication | SPF and DMARC policy |
| Domain reputation | VirusTotal detections and matching IP addresses |
| IP reputation | GreyNoise noise, high AbuseIPDB scores, and shared hosting |
| Mailboxes and breaches | Mailboxes on the domain and their known breaches |
| Page scans and leaks | URLScan pages and LeakIX events |
| Accounts | Exact email address or username matches from User Scanner |
| Suspicious email | Authentication results, registration dates, links, and sending addresses that also host a landing page |

## Reading the results

- **A confirmed CVE** means Shodan tagged it on a host attributed to the target. **A suspected CVE** is a product match only. Check the version and patch status of both.
- **An account match** is a lead, not proof that two accounts belong to the same person.
- **A source that returned nothing** is different from one that failed or was skipped. The dossier shows which happened.
