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

The easiest way to set these is **Settings** in the console, which writes them to `.env` and tests the connection. A service appears as a choice once it has a key and a model.

| Service | `--analyze` name | Key | Model |
|---------|------------------|-----|-------|
| Claude | `claude` | `ANTHROPIC_API_KEY` | `ANTHROPIC_MODEL` |
| OpenAI | `openai` | `OPENAI_API_KEY` | `OPENAI_MODEL` |
| Google Gemini | `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL` |
| OpenRouter | `openrouter` | `OPENROUTER_API_KEY` | `OPENROUTER_MODEL` |
| Mistral | `mistral` | `MISTRAL_API_KEY` | `MISTRAL_MODEL` |
| Groq | `groq` | `GROQ_API_KEY` | `GROQ_MODEL` |
| xAI Grok | `xai` | `XAI_API_KEY` | `XAI_MODEL` |
| DeepSeek | `deepseek` | `DEEPSEEK_API_KEY` | `DEEPSEEK_MODEL` |
| Ollama | `local` | `OLLAMA_API_KEY` | `OLLAMA_MODEL` |
| Other service | `custom` | `CUSTOM_LLM_API_KEY` | `CUSTOM_LLM_MODEL` |

Other settings:

| Variable | Built-in default | Used for |
|----------|------------------|----------|
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Ollama server |
| `OLLAMA_MODEL` | `llama3.2` | Ollama model name. `OLLAMA_API_KEY` is only needed for Ollama Cloud. |
| `CUSTOM_LLM_BASE_URL` | none | Address of a server that accepts the OpenAI format, such as `http://127.0.0.1:1234/v1` |
| `ANTHROPIC_MODEL` | `claude-opus-5-6` | Claude model ID. The other cloud services have no default model. |
| `ANTHROPIC_MAX_TOKENS` | `16384` | Longest Claude response, from 1024 to 128000. A response that does not fit is tried once more with 64000. |

**`.env.example` points Ollama at the cloud.** It sets `OLLAMA_BASE_URL=https://ollama.com` and `OLLAMA_MODEL=gemma4:31b`, so `--analyze local` sends the report to Ollama Cloud. To keep analysis on your own machine, use these values instead:

```dotenv
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2
```

### Changing keys from another device

On the machine running OSINT Hub, you can change AI keys right away. From any other device, Settings asks for a password that you set once on that machine:

```bash
osint-hub settings-password
```

Only a salted hash is saved, as `SETTINGS_PASSWORD_HASH` in `.env`. Unlocking lasts 30 minutes or until you reload the page. Five wrong passwords pause unlocking for a minute. The password protects AI settings only, not dossiers or investigations.

The console uses plain HTTP, so on a network you don't fully trust, connect through SSH to encrypt the password and keys. Run this on your own device, then open `http://localhost:8741`:

```bash
ssh -L 8741:<address the console listens on>:8741 <user>@<that machine>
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
| `AI_TIMEOUT` | `300` | Seconds to wait for other AI services, except Claude |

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
