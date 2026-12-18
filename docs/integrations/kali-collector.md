# Integrations & Kali Linux Setup

## Nmap XML Import
1. Run `nmap -sV -oX scan.xml <target>` on your testing host.
2. Open **Targets / Assets -> Import Nmap XML** (or use Dashboard quick action).
3. Review the parsed hosts, services, duplicates, and deterministic scope checks before confirming commit.
4. Parsing uses `defusedxml` (no DTD/XXE/entity expansion) and stores the raw scan safely in the encrypted vault.

## Kali Linux Companion Collector
```bash
# On Kali Linux
python3 -m venv .venv && source .venv/bin/activate
pip install fastapi pydantic pydantic-settings httpx typer cryptography defusedxml
python -m apps.collector.agent.cli configure --url http://<WINDOWS_HOST>:8742 --device-id <ID> --token <TOKEN> --engagement <ENGAGEMENT_ID>
python -m apps.collector.agent.cli run -- nmap -sV 192.0.2.10
```
