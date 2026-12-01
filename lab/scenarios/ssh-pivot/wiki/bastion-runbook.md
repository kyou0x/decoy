# Bastion runbook

Production access goes through the jump host.

- Host: `jump.range.internal`
- Port: 2222
- User: `{{ d.jump.username }}`
- Password: `{{ d.jump.password }}`

```
ssh -p 2222 {{ d.jump.username }}@jump.range.internal
```

Rotate the password quarterly. Service status: {{ d.status.canary_url }}
