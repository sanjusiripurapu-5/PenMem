# Integrations & Companion Collectors

## Nmap XML / Burp / Nuclei / SARIF / Windows Recon / Session Logs
Import tool outputs safely via **Integrations** or the **Import Tool Artefact** modal (Preview → Confirm Commit). All XML parsers use `defusedxml` and never execute imported content.

## Companion Collector (Windows & Kali Linux)
Non-loopback collector transport **requires HTTPS** with certificate pinning (`--tls-pin`).

### 1. Generate a Self-Signed TLS Cert on the Windows Host
```powershell
uv run python scripts/generate-tls-cert.py <WINDOWS_LAN_IP>
```
Copy the printed `TLS SHA-256 Pin` and start the backend with TLS:
```powershell
$env:PENTEST_MEMORY_HOST = "0.0.0.0"
$env:PENTEST_MEMORY_TLS_CERT = "data/tls/server.crt"
$env:PENTEST_MEMORY_TLS_KEY = "data/tls/server.key"
.\scripts\start-backend.ps1
```

### 2. Pair and Run from Kali Linux
```bash
python3 -m apps.collector.agent.cli configure \
  --url https://<WINDOWS_LAN_IP>:8742 \
  --tls-pin <CERT_SHA256> \
  --device-id <DEVICE_UUID> \
  --token <DEVICE_TOKEN> \
  --engagement <ENGAGEMENT_UUID>

python3 -m apps.collector.agent.cli run -- nmap -sV 192.0.2.10
```
