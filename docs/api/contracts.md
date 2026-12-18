# API & Event Contracts

- Base URL: `http://127.0.0.1:8742/api/v1`
- OpenAPI Schema: `http://127.0.0.1:8742/api/openapi.json`
- Shared Pydantic Contracts: `shared/schemas/models.py` and `shared/event_contracts/envelope.py`

## Collector Event Ingestion
`POST /api/v1/collector/events`
- Headers: `X-Device-Id: <uuid>`, `Authorization: Bearer <device_token>`
- Idempotency: `(device_id, event_id)` deduplication in `collector_idempotency`.
- Payload limit: 1 MiB.
