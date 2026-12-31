<img src="web/public/logo.png" alt="" width="112">

# OSINT Hub

Investigate a domain, a person, or a suspicious email from one local console. OSINT Hub gathers public intelligence from more than 20 sources, connects the findings, and saves them as a dossier you can review, search, and analyze.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

![Dossier overview showing key counts, the top risks for a domain, and the status of each source](docs/images/overview.png)

> [!IMPORTANT]
> Only investigate targets you are authorized to assess, and follow the terms and rate limits of each source.

## Features

- **Four kinds of investigation:** domain, people, domain and people, or a suspicious email.
- **Useful without API keys:** DNS, certificates, domain registration, and mail protection need no key. Add keys to turn on [more sources](docs/collectors.md#sources).
- **Connected findings:** fixed rules link hostnames, services, CVEs, leaks, and mailboxes, so the connections do not depend on AI.
- **Optional AI analysis:** use Claude, OpenAI, Gemini, Ollama, or another service to summarize the evidence and rank targets.
- **Files you keep:** every run is saved on your machine as JSON and Markdown.

## Quick start

You need Python 3.11 or later.

```bash
git clone https://github.com/gabrielslabdotcom/OSINT_Hub.git
cd OSINT_Hub
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[web,people]"
cp .env.example .env
osint-hub web --open
```

On Windows, activate the environment with `.venv\Scripts\activate`.

The console opens at `http://127.0.0.1:8741`. Add any API keys you have to `.env`. Sources without a key are skipped. See [Configuration](docs/configuration.md) for every setting.

## The console

The screenshots use invented data.

### Start an investigation

Choose what to investigate and whether to add AI analysis. For email, paste the headers or add an `.eml` file.

![New investigation form with domain, people, and email modes beside a list of recent dossiers](docs/images/new-investigation.png)

### Add your AI keys

Open **Settings**, choose a service, and paste your key. The console tests it and lists the models you can use.

![Settings page listing AI services, with the form for one service open](docs/images/settings.png)

### Watch the sources report in

See what each source found, how long it took, and why any of them failed.

![Live progress for a domain investigation, with finished, running, waiting, and failed sources](docs/images/live-progress.png)

### Review what is exposed

Known-exploited CVEs are marked confirmed or suspected, alongside leaks and internet-facing services.

![Exposure tab listing known-exploited CVEs, leak events, and internet-facing services](docs/images/exposure.png)

### Trace a suspicious email

Check who sent it, whether it passed authentication, and where its links lead. Links that point into a private network are recorded but never opened.

![Email tab showing failed sender authentication and a redirect to a private address that was not requested](docs/images/email.png)

## Command line

```bash
# Investigate a domain
osint-hub all corp.example

# Add AI analysis
osint-hub all corp.example --analyze claude

# Look up a person
osint-hub all --mode people --email alice@corp.example --username alice

# Investigate a suspicious email
osint-hub all --mode email --eml ./sample.eml
```

Each run is saved in `runs/`. See the [command line reference](docs/cli.md) for every command, option, and output file.

## AI analysis

Analysis is off unless you ask for it, and is not available for people-only runs. It sends the full report to the model you choose, including hostnames, IP addresses, and mailboxes.

- **Cloud services:** add a key in **Settings** for Claude, OpenAI, Google Gemini, OpenRouter, Mistral, Groq, xAI, or DeepSeek.
- **Your own server:** use **Other service** for anything that accepts the OpenAI format, such as LM Studio.
- **Ollama:** the supplied `.env.example` points to Ollama Cloud. To keep the report on your machine, [switch to a local server](docs/configuration.md#ai-analysis).

Remove client details before sending a real engagement to a cloud model. Treat the results as leads to verify.

## Privacy and safety

- **The console has no login.** It accepts connections only from your own machine unless you pass `--allow-remote`. Use that only on a network you trust.
- **Sources see what you search for.** Each one receives the domain, IP address, email address, or username it looks up.
- **Email mode opens links from your machine**, so the sites behind them can see your IP address.
- **Some people checks can notify the person.** They are off by default.
- **AI keys stay on your machine.** Settings saves them to `.env` and never shows them again. To change them from another device, first [set a settings password](docs/configuration.md#changing-keys-from-another-device).
- **Keep `.env` and `runs/` private.** Git ignores both, because they hold your API keys and target details.

## Development

Run the tests:

```bash
python -m unittest discover -s tests
```

To work on the console, start `osint-hub web`, then run the development server in a second terminal:

```bash
cd web
npm install
npm run dev
```

Run `npm run build` in `web/` when you finish. It updates the files in `osint_hub/webapp/static/`, which are committed.

## Documentation

- [Configuration](docs/configuration.md): API keys, AI models, and limits
- [Sources and correlation rules](docs/collectors.md): what each mode runs and how findings are connected
- [Command line](docs/cli.md): commands, options, and run files
- [Phishing playbook](docs/phishing-playbook.md): what to check in a suspicious message
- [Troubleshooting](docs/troubleshooting.md): common problems and fixes

## License

[MIT](LICENSE)
