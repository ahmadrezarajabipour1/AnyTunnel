# Contributing to PivoTunnel

1. Keep `app/server.py` and `scripts/xray-apply` free of external PyPI dependencies so the gateway stays pure Python 3 standard library.
2. Never commit `/opt/xray-panel/data/*`, private keys, tokens, API keys, or live V2Ray subscription payloads.
3. Ensure every new UI string supports both English (`en`, default) and Persian (`fa`) in `app/index.html`.
4. Run syntax checks and the unit test suite before submitting changes:

```bash
python3 -m py_compile app/server.py scripts/xray-apply tests/test_pivotunnel.py
bash -n scripts/v2ray-tproxy.sh scripts/install.sh
python3 -m unittest discover -s tests -v
```
