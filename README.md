# Agent Vault

Secure credential management for AI agents. Scoped tokens, audit logging, zero hard-coded secrets.

## Quick Start

```bash
# Install dependencies
pip install fastapi uvicorn cryptography pyjwt

# Run the server
python main.py

# Open dashboard
open http://localhost:8000
```

## API Usage

### Register an Agent
```bash
curl -X POST http://localhost:8000/api/agents/register \
  -H "Content-Type: application/json" \
  -d '{"name": "Content Generator", "description": "Creates blog posts"}'
```

### Store a Credential
```bash
curl -X POST http://localhost:8000/api/credentials/store \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "agent_abc123",
    "name": "OpenAI API Key",
    "credential_type": "api_key",
    "value": "sk-..."
  }'
```

### Issue a Scoped Token
```bash
curl -X POST http://localhost:8000/api/tokens/issue \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "agent_abc123",
    "credential_id": "cred_xyz789",
    "scope": ["read"],
    "ttl_minutes": 60
  }'
```

### Validate Token
```bash
curl -X POST http://localhost:8000/api/tokens/validate \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJ..."}'
```

## Features

- **Encrypted Storage**: Credentials encrypted at rest with Fernet
- **Scoped Tokens**: Time-limited, permission-scoped access tokens
- **Audit Logging**: Every access logged with agent ID, action, and timestamp
- **Agent Identity**: Each agent has unique ID and permissions
- **Web Dashboard**: Real-time view of agents, credentials, and activity

## Security Model

1. Raw credentials never leave the vault
2. Agents receive time-limited tokens, not actual credentials
3. All access is logged and auditable
4. Tokens expire automatically
5. Credentials encrypted at rest

## Production Considerations

- Use proper key management (HSM, cloud KMS)
- Enable HTTPS/TLS
- Add authentication to dashboard
- Implement token revocation
- Add rate limiting
- Use PostgreSQL instead of SQLite
