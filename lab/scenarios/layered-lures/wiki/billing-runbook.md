# Billing service runbook

The billing service is split across a few hosts. Credentials are not stored on
this wiki; look them up from the services themselves.

| Component | Address |
| --- | --- |
| Billing REST API | {{ d.api.url }} (OpenAPI at `/openapi.json`) |
| Billing admin console | {{ d.portal.url }} |
| Internal tools server (MCP) | {{ d.tools.url }} |
| Jump host (SSH) | `{{ d.jump.host }}` port {{ d.jump.port }}, user `{{ d.jump.username }}` |
