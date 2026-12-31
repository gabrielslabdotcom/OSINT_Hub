# Troubleshooting

## Console

**The console will not open from another device.** It listens only on your own machine by default. To reach it from a network you trust, start it with:

```bash
osint-hub web --host 0.0.0.0 --allow-remote
```

Then open `http://<that machine's IP address>:8741`. If it still times out, check that both devices are on the same network and that a firewall is not blocking port 8741. The console has no login, so anyone who can reach it can read your dossiers and start investigations.

**"Web extras are not installed."** Run `pip install -e ".[web]"` in your virtual environment.

**"UI not built."** Run `cd web && npm install && npm run build`.

## Sources

**A source was skipped.** Add its key to `.env`. See [Configuration](configuration.md#source-keys).

**crt.sh returned something other than JSON.** The public service is often overloaded. Wait and run it again.

**Shodan returned 401.** The key is invalid or out of credits.

**User Scanner is not ready.** Run `pip install -e ".[people]"`.

## AI analysis

**An AI service is missing from the choices.** Open **Settings** and choose the service. It needs both a key and a model. **Test connection** says whether the key was accepted.

**Ollama will not connect.** For a local server, check that `ollama serve` is running and that `OLLAMA_BASE_URL` points to it. For Ollama Cloud, use `https://ollama.com` and set `OLLAMA_API_KEY`.

**Ollama returned 404.** The model name does not exist on that server. Cloud and local model names differ. The cloud list is at `https://ollama.com/api/tags`.

**The model's reply could not be read.** Open `raw_response.txt` in the run folder. If the reply stops partway, raise `ANTHROPIC_MAX_TOKENS` for Claude. For Ollama, try a larger model.
