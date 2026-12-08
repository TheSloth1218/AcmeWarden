# AcmeWarden

AcmeWarden is a Python CLI for AI-powered security log analysis and detection rule generation. It uses Qwen through an OpenAI-compatible inference API to classify log entries, assign severity scores, and generate draft detection rules from its findings.

## Features

- BENIGN, SUSPICIOUS, MALICIOUS, and UNKNOWN classifications
- Severity scoring from 1 to 5 (0 for unknown results)
- Validated JSON responses and safe fallback on invalid model output
- Concurrent batch processing with configurable worker count and entry limit
- Plain-text logs and CSV records, including Windows Security log exports
- CSV and JSON result exports
- Sigma, iptables, and grep extended regex rule generation
- Hardened prompts that treat logs as untrusted data
- Streaming Qwen inference with thinking mode disabled
- Offline pytest tests and GitHub Actions CI with Semgrep

## Setup

Use Python 3.12 (the CI version), and an OpenAI-compatible Qwen endpoint. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export QWEN_BASE_URL="http://your-server:8000/v1"
read -rs -p 'Qwen API key: ' QWEN_API_KEY; echo
export QWEN_API_KEY
```

`QWEN_MODEL` can optionally specify a model ID. Otherwise AcmeWarden uses the first model returned by the server.

On Windows, activate `.venv\Scripts\Activate.ps1` and set the environment variables using PowerShell:

```powershell
$env:QWEN_BASE_URL = "http://your-server:8000/v1"
$env:QWEN_API_KEY = Read-Host "Qwen API key" -MaskInput
```

The PowerShell example uses PowerShell 7. Install Semgrep in Linux or WSL if necessary.

## Usage

```bash
python logtriage.py --help
python logtriage.py --input ssh_auth_log.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
```

`ssh_auth_log.txt` contains synthetic SSH and sudo events for testing. Replace it with an authorized log file for real analysis.

| Option | Description |
|---|---|
| `--input`, `-i` | Input log file (required) |
| `--output`, `-o` | CSV output (default: `triage_results.csv`) |
| `--json` | Optional JSON output path |
| `--limit` | Maximum entries (default: 200) |
| `--max-workers` | Parallel model requests (default: 4) |
| `--rule` | `none`, `sigma`, `iptables`, or `regex` |
| `--rule-out` | Rule output path (default: `detection_rule.txt`) |

## Testing

Tests use a fake model and do not require an API key or a model server.

```bash
python -m pytest
semgrep scan --config auto logtriage.py
```

GitHub Actions runs both checks for pushes to `main` and pull requests.

## Security considerations

Logs are sent to the configured model server. Use authorized, sanitized data and keep real logs and their outputs out of public repositories. API credentials are read from environment variables. Prompt injection mitigations reduce risk but do not guarantee correct classification. Model responses are validated, and failures are recorded as UNKNOWN. Individual entries are limited to 2,000 characters; review the original logs when investigating findings. Generated rules are drafts for review and testing; the CLI never executes them. CSV cells that could become spreadsheet formulas are escaped; JSON retains their original values.

## License

MIT. See `LICENSE`.
