# Contributing to AnyTunnel

1. Keep `app/server.py` and `scripts/xray-apply` free of external PyPI dependencies so the gateway stays pure Python 3 standard library.
2. Never commit `/opt/xray-panel/data/*`, private keys, tokens, API keys, or live V2Ray subscription payloads.
3. Run syntax checks and the test suite before submitting changes:

```bash
python3 -m py_compile app/server.py scripts/xray-apply
python3 -m unittest discover -s tests -v
```
