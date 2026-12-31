# Command line

`python -m osint_hub` works the same as `osint-hub`. Add `--help` to any command to see its options.

## Commands

| Command | What it does |
|---------|--------------|
| `osint-hub all` | Collects and writes the report, with optional AI analysis |
| `osint-hub collect` | Collects only |
| `osint-hub report --run <folder>` | Writes the correlations, report, and worklist for a run |
| `osint-hub phase2 --run <folder>` | Rebuilds only the worklist |
| `osint-hub analyze --run <folder>` | Sends a run's report to an AI model |
| `osint-hub targets --run <folder>` | Ranks targets from the AI analysis |
| `osint-hub compare --run <folder>` | Compares the Ollama and Claude analyses in the terminal |
| `osint-hub web` | Opens the investigation console |
| `osint-hub --version` | Prints the version |

## Options for `collect` and `all`

| Option | Default | What it does |
|--------|---------|--------------|
| `domain` | none | Target domain. Required for `domain` and `both`. |
| `--mode` | `domain` | `domain`, `people`, `both`, or `email` |
| `--email` | none | Email address to look up in `people` or `both` (repeatable) |
| `--username` | none | Username to look up in `people` or `both` (repeatable) |
| `--scan-depth` | `standard` | `quick`, `standard`, or `full` |
| `--allow-loud` | off | Allows checks that may notify the person. Also needs `PEOPLE_SCAN_ALLOW_LOUD=true`. |
| `--eml` | none | Raw message or headers file. Required for `email`. |
| `--out` | `runs/` | Folder that holds the runs |
| `--analyze` | `none` | `none`, or the name of an [AI service](configuration.md#ai-analysis) such as `claude`, `openai`, or `local` (`all` only) |

For `analyze`, choose the model with `--provider local` (the default) or another service, such as `--provider claude`. `local` means the Ollama server in your settings, which [may be in the cloud](configuration.md#ai-analysis). People-only runs cannot be analyzed.

## Options for `web`

| Option | Default | What it does |
|--------|---------|--------------|
| `--host` | `127.0.0.1` | Address to listen on |
| `--port` | `8741` | Port to listen on |
| `--open` | off | Opens a browser tab |
| `--allow-remote` | off | Allows an address other than localhost. **The console has no login**, so use this only on a network you trust. |

## Options for `settings-password`

Sets the password for [changing AI keys from another device](configuration.md#changing-keys-from-another-device). It asks for the password, so nothing ends up in your shell history. `--remove` deletes it.

## Examples

```bash
# Collect and report, without AI
osint-hub all corp.example

# Add analysis with Claude
osint-hub all corp.example --analyze claude

# Look up a person
osint-hub all --mode people --email alice@corp.example --username alice

# Domain and people together
osint-hub all corp.example --mode both --username alice --scan-depth quick

# Investigate a suspicious email
osint-hub all --mode email --eml ./sample.eml
```

Or run each step yourself, using the folder that `collect` prints:

```bash
osint-hub collect corp.example
osint-hub report --run runs/corp.example_20261023T120000
osint-hub analyze --run runs/corp.example_20261023T120000 --provider claude
osint-hub targets --run runs/corp.example_20261023T120000
```

## Run files

Each run is saved in `runs/<name>_<timestamp>/`. The name is the target domain, `people`, or `phish`, so email addresses and usernames never appear in the folder name. Git ignores `runs/`.

| File | Contents |
|------|----------|
| `sources/*.json` | Results and status from each source |
| `bundle.json` | All results in one common format |
| `manifest.json` | Mode, target, timings, and source status |
| `correlations.json` | Connections found by the [correlation rules](collectors.md#correlation-rules) |
| `report.md` | Readable report |
| `phase2.json` | Worklist, including the status of each task |
| `analysis_<service>.json` | AI analysis, one file per service, such as `analysis_claude.json` |
| `target_list.json` | Ranked targets |
| `raw_response.txt` | The model's reply, saved only when it could not be read |
