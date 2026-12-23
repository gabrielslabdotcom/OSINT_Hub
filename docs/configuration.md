# Configuration

OSINT Hub reads its settings from a `.env` file in the repository root. Copy the example and fill in the keys you have:

```bash
cp .env.example .env
```

- Every key is optional. A source without its key is skipped.
- Values in `.env` override variables already set in your shell.
- Only the `.env` in the repository root is read. A file such as `~/.env` is ignored.

## Source keys

| Variable | Used for |
|----------|----------|
| `SHODAN_API_KEY` | Shodan search and host lookups |
| `GITHUB_TOKEN` | GitHub code search |
| `CENSYS_API_TOKEN` | Censys Platform search (preferred) |
| `CENSYS_ORGANIZATION_ID` | Censys organization, optional with the platform token |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | Censys legacy search, when there is no platform token |
| `HUNTER_API_KEY` | Hunter mailbox search and phone lookups |
| `TOMBA_API_KEY`, `TOMBA_SECRET` | Tomba mailbox search and phone lookups (both required) |
| `SECURITYTRAILS_API_KEY` | SecurityTrails subdomains |
| `GREYNOISE_API_KEY` | GreyNoise context for IP addresses |
| `URLSCAN_API_KEY` | URLScan search, plus scans of links in Email mode |
| `VIRUSTOTAL_API_KEY` | VirusTotal domain reports, plus link reports in Email mode |
| `PDCP_API_KEY` | ProjectDiscovery Chaos and associated domains |
| `LEAKIX_API_KEY` | LeakIX events |
| `HIBP_API_KEY` | Have I Been Pwned breach checks |
| `ABUSEIPDB_API_KEY` | AbuseIPDB reputation |
| `IPINFO_TOKEN` | IPinfo organization and network details |

## AI analysis

| Variable | Built-in default | Used for |
|----------|------------------|----------|
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Ollama server |
| `OLLAMA_MODEL` | `llama3.2` | Ollama model name |
| `OLLAMA_API_KEY` | none | Ollama Cloud, not needed for a local server. `OLLAMA_API` also works. |
| `ANTHROPIC_API_KEY` | none | Claude |
| `ANTHROPIC_MODEL` | `claude-sonnet-4-5` | Claude model ID |
| `ANTHROPIC_MAX_TOKENS` | `16384` | Longest Claude response, from 1024 to 128000 |

**`.env.example` points Ollama at the cloud.** It sets `OLLAMA_BASE_URL=https://ollama.com` and `OLLAMA_MODEL=gemma4:31b`, so `--analyze local` sends the report to Ollama Cloud. To keep analysis on your own machine, use these values instead:

```dotenv
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2
```

## Limits

| Variable | Default | Limits |
|----------|---------|--------|
| `DNS_MAX_HOSTS` | `80` | Discovered names to resolve |
| `SHODAN_MAX_HOSTS` | `15` | IP addresses to look up |
| `GITHUB_MAX_RESULTS` | `30` | Code search results |
| `HUNTER_MAX_EMAILS` | `25` | Mailboxes from Hunter |
| `HTTP_TIMEOUT` | `30` | Seconds to wait for a source |
| `OLLAMA_TIMEOUT` | `180` | Seconds to wait for Ollama |

## People searches

| Variable | Default | Controls |
|----------|---------|----------|
| `PEOPLE_PHONE_ENRICH_MAX` | `5` | Extra phone lookups for mailboxes without a number (`0` turns them off) |
| `PEOPLE_SCAN_MAX_EMAILS` | `10` | Email addresses sent to User Scanner |
| `PEOPLE_SCAN_MAX_USERNAMES` | `10` | Usernames sent to User Scanner |
| `PEOPLE_SCAN_TIMEOUT` | `120` | Seconds allowed for the whole scan |
| `PEOPLE_SCAN_MAX_CONCURRENCY` | `8` | Checks running at once |
| `PEOPLE_SCAN_ALLOW_LOUD` | `false` | Permits checks that may notify the person |
| `PEOPLE_SCAN_INCLUDE_NSFW` | `false` | Includes adult platforms |

Checks that may notify the person run only when `PEOPLE_SCAN_ALLOW_LOUD=true` **and** you pass `--allow-loud` for that run.
