# AcmeWarden Demo

AcmeWarden analyzes security logs using Qwen, exports labeled results, and generates draft detection rules from suspicious or malicious entries. A future improvement would be to validate generated Sigma rules automatically and correlate related events across multiple log entries.

## Demo steps

Configure the Qwen endpoint and API key before recording so credentials are not visible. Show the following commands and their results:

```bash
python logtriage.py --help
python logtriage.py --input ssh_auth_log.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
cat rule.txt
python -m pytest
semgrep scan --config auto logtriage.py
```

On Windows PowerShell, use `Get-Content rule.txt` in place of `cat rule.txt` if preferred.

## Recording or screenshots

TODO: Add the actual 2–3 minute recording link or labeled demo screenshots after running the tool against the Qwen server.
