from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
import sqlite3
import hashlib
import secrets
import json
from cryptography.fernet import Fernet
import jwt
import os

app = FastAPI(title="Agent Vault", version="1.0.0")

# Encryption key for credentials (in production, use proper key management)
ENCRYPTION_KEY = os.environ.get("VAULT_ENCRYPTION_KEY", Fernet.generate_key().decode()).encode()
cipher_suite = Fernet(ENCRYPTION_KEY)

# JWT secret for tokens
JWT_SECRET = os.environ.get("VAULT_JWT_SECRET", secrets.token_hex(32))

# Database path (configurable for Railway/Docker)
DB_PATH = os.environ.get("DB_PATH", "agent_vault.db")

# Database setup
def init_db():
    os.makedirs(os.path.dirname(DB_PATH) if os.path.dirname(DB_PATH) else ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    # Agents table
    c.execute('''CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        permissions TEXT,  -- JSON array of allowed actions
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP
    )''')
    
    # Credentials table
    c.execute('''CREATE TABLE IF NOT EXISTS credentials (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        name TEXT NOT NULL,
        credential_type TEXT,  -- api_key, password, token, etc.
        encrypted_value BLOB NOT NULL,
        metadata TEXT,  -- JSON with additional info
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (agent_id) REFERENCES agents(id)
    )''')
    
    # Audit log table
    c.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        agent_id TEXT,
        action TEXT NOT NULL,
        resource_type TEXT,
        resource_id TEXT,
        status TEXT,  -- success, failure
        details TEXT,
        ip_address TEXT
    )''')
    
    conn.commit()
    conn.close()

init_db()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def log_audit(agent_id: str, action: str, resource_type: str = None, 
              resource_id: str = None, status: str = "success", 
              details: str = None, ip: str = None):
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO audit_logs 
                 (agent_id, action, resource_type, resource_id, status, details, ip_address)
                 VALUES (?, ?, ?, ?, ?, ?, ?)''',
              (agent_id, action, resource_type, resource_id, status, details, ip))
    conn.commit()
    conn.close()

# Pydantic models
class AgentRegister(BaseModel):
    name: str
    description: Optional[str] = None
    permissions: Optional[List[str]] = ["read"]

class CredentialStore(BaseModel):
    agent_id: str
    name: str
    credential_type: str = "api_key"
    value: str
    metadata: Optional[Dict[str, Any]] = None

class TokenRequest(BaseModel):
    agent_id: str
    credential_id: str
    scope: Optional[List[str]] = None
    ttl_minutes: int = 60

class TokenValidate(BaseModel):
    token: str

# API Routes
@app.post("/api/agents/register")
def register_agent(agent: AgentRegister, request: Request):
    agent_id = f"agent_{secrets.token_hex(8)}"
    conn = get_db()
    c = conn.cursor()
    
    try:
        c.execute('''INSERT INTO agents (id, name, description, permissions)
                     VALUES (?, ?, ?, ?)''',
                  (agent_id, agent.name, agent.description, json.dumps(agent.permissions)))
        conn.commit()
        log_audit(agent_id, "agent_registered", ip=request.client.host)
        return {"agent_id": agent_id, "name": agent.name, "status": "created"}
    except Exception as e:
        log_audit(agent_id, "agent_register_failed", status="failure", details=str(e))
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/agents")
def list_agents():
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id, name, description, created_at, last_seen FROM agents ORDER BY created_at DESC')
    agents = [dict(row) for row in c.fetchall()]
    conn.close()
    return {"agents": agents, "count": len(agents)}

@app.post("/api/credentials/store")
def store_credential(cred: CredentialStore, request: Request):
    # Verify agent exists
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM agents WHERE id = ?', (cred.agent_id,))
    if not c.fetchone():
        conn.close()
        log_audit(cred.agent_id, "credential_store_failed", status="failure", 
                  details="Agent not found", ip=request.client.host)
        raise HTTPException(status_code=404, detail="Agent not found")
    
    credential_id = f"cred_{secrets.token_hex(8)}"
    encrypted_value = cipher_suite.encrypt(cred.value.encode())
    
    try:
        c.execute('''INSERT INTO credentials 
                     (id, agent_id, name, credential_type, encrypted_value, metadata)
                     VALUES (?, ?, ?, ?, ?, ?)''',
                  (credential_id, cred.agent_id, cred.name, cred.credential_type,
                   encrypted_value, json.dumps(cred.metadata) if cred.metadata else None))
        conn.commit()
        log_audit(cred.agent_id, "credential_stored", "credential", credential_id,
                  ip=request.client.host)
        return {"credential_id": credential_id, "status": "stored"}
    except Exception as e:
        log_audit(cred.agent_id, "credential_store_failed", status="failure", 
                  details=str(e), ip=request.client.host)
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/credentials/{agent_id}")
def list_credentials(agent_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute('''SELECT id, name, credential_type, created_at, metadata 
                 FROM credentials WHERE agent_id = ? ORDER BY created_at DESC''', (agent_id,))
    creds = []
    for row in c.fetchall():
        cred = dict(row)
        if cred['metadata']:
            cred['metadata'] = json.loads(cred['metadata'])
        creds.append(cred)
    conn.close()
    return {"credentials": creds, "count": len(creds)}

@app.post("/api/tokens/issue")
def issue_token(req: TokenRequest, request: Request):
    conn = get_db()
    c = conn.cursor()
    
    # Verify credential exists and belongs to agent
    c.execute('SELECT id, agent_id, encrypted_value FROM credentials WHERE id = ?', 
              (req.credential_id,))
    row = c.fetchone()
    conn.close()
    
    if not row:
        log_audit(req.agent_id, "token_issue_failed", "credential", req.credential_id,
                  "failure", "Credential not found", request.client.host)
        raise HTTPException(status_code=404, detail="Credential not found")
    
    if row['agent_id'] != req.agent_id:
        log_audit(req.agent_id, "token_issue_failed", "credential", req.credential_id,
                  "failure", "Agent not authorized for this credential", request.client.host)
        raise HTTPException(status_code=403, detail="Not authorized for this credential")
    
    # Create scoped token
    exp = datetime.utcnow() + timedelta(minutes=req.ttl_minutes)
    payload = {
        "agent_id": req.agent_id,
        "credential_id": req.credential_id,
        "scope": req.scope or ["read"],
        "exp": exp,
        "iat": datetime.utcnow(),
        "jti": secrets.token_hex(16)  # Unique token ID for revocation
    }
    
    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    
    log_audit(req.agent_id, "token_issued", "token", req.credential_id,
              ip=request.client.host, details=f"TTL: {req.ttl_minutes}min")
    
    return {
        "token": token,
        "expires_at": exp.isoformat(),
        "scope": req.scope or ["read"]
    }

@app.post("/api/tokens/validate")
def validate_token(req: TokenValidate):
    try:
        payload = jwt.decode(req.token, JWT_SECRET, algorithms=["HS256"])
        
        # Check if token is expired (jwt.decode does this automatically)
        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT encrypted_value FROM credentials WHERE id = ?', 
                  (payload['credential_id'],))
        row = c.fetchone()
        conn.close()
        
        if not row:
            return {"valid": False, "error": "Credential no longer exists"}
        
        # Decrypt and return (in real usage, you'd return a temporary access key)
        decrypted = cipher_suite.decrypt(row['encrypted_value']).decode()
        
        log_audit(payload['agent_id'], "token_validated", "token", payload['credential_id'])
        
        return {
            "valid": True,
            "agent_id": payload['agent_id'],
            "credential_id": payload['credential_id'],
            "scope": payload['scope'],
            "expires_at": payload['exp'],
            "access_key": decrypted[:8] + "..."  # Partial reveal for verification
        }
    except jwt.ExpiredSignatureError:
        return {"valid": False, "error": "Token expired"}
    except jwt.InvalidTokenError:
        return {"valid": False, "error": "Invalid token"}

@app.get("/api/audit/logs")
def get_audit_logs(limit: int = 50):
    conn = get_db()
    c = conn.cursor()
    c.execute('''SELECT * FROM audit_logs 
                 ORDER BY timestamp DESC LIMIT ?''', (limit,))
    logs = [dict(row) for row in c.fetchall()]
    conn.close()
    return {"logs": logs, "count": len(logs)}

# Dashboard HTML
dashboard_html = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Agent Vault</title>
    <style>
        :root {
            --bg: #0a0a0f;
            --surface: #12121a;
            --surface-hover: #1a1a25;
            --border: #2a2a3a;
            --text: #e4e4e7;
            --text-muted: #71717a;
            --accent: #22d3ee;
            --accent-dim: #0891b2;
            --success: #22c55e;
            --danger: #ef4444;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 0 auto; padding: 2rem; }
        header {
            border-bottom: 1px solid var(--border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }
        h1 { font-size: 1.875rem; font-weight: 700; letter-spacing: -0.025em; }
        .subtitle { color: var(--text-muted); margin-top: 0.25rem; }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 0.75rem;
            padding: 1.5rem;
        }
        .card:hover { border-color: var(--accent-dim); }
        .stat-value {
            font-size: 2.25rem;
            font-weight: 700;
            color: var(--accent);
        }
        .stat-label { color: var(--text-muted); font-size: 0.875rem; }
        h2 {
            font-size: 1.25rem;
            font-weight: 600;
            margin-bottom: 1rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        .section { margin-bottom: 2.5rem; }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.875rem;
        }
        th, td {
            text-align: left;
            padding: 0.75rem;
            border-bottom: 1px solid var(--border);
        }
        th {
            color: var(--text-muted);
            font-weight: 500;
            text-transform: uppercase;
            font-size: 0.75rem;
            letter-spacing: 0.05em;
        }
        tr:hover { background: var(--surface-hover); }
        .badge {
            display: inline-flex;
            align-items: center;
            padding: 0.25rem 0.5rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 500;
        }
        .badge-success { background: rgba(34, 197, 94, 0.2); color: var(--success); }
        .badge-danger { background: rgba(239, 68, 68, 0.2); color: var(--danger); }
        .badge-info { background: rgba(34, 211, 238, 0.2); color: var(--accent); }
        .btn {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.5rem 1rem;
            background: var(--accent-dim);
            color: white;
            border: none;
            border-radius: 0.5rem;
            font-size: 0.875rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
        }
        .btn:hover { background: var(--accent); }
        .form-group { margin-bottom: 1rem; }
        label {
            display: block;
            font-size: 0.875rem;
            font-weight: 500;
            margin-bottom: 0.25rem;
            color: var(--text-muted);
        }
        input, select {
            width: 100%;
            padding: 0.5rem 0.75rem;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 0.5rem;
            color: var(--text);
            font-size: 0.875rem;
        }
        input:focus, select:focus {
            outline: none;
            border-color: var(--accent);
        }
        .log-entry {
            display: flex;
            align-items: center;
            gap: 1rem;
            padding: 0.75rem;
            border-bottom: 1px solid var(--border);
            font-size: 0.875rem;
        }
        .log-time { color: var(--text-muted); font-family: monospace; }
        .log-action { font-weight: 500; }
        .empty-state {
            text-align: center;
            padding: 3rem;
            color: var(--text-muted);
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔐 Agent Vault</h1>
            <p class="subtitle">Secure credential management for AI agents</p>
        </header>

        <div class="grid">
            <div class="card">
                <div class="stat-value" id="agent-count">-</div>
                <div class="stat-label">Registered Agents</div>
            </div>
            <div class="card">
                <div class="stat-value" id="cred-count">-</div>
                <div class="stat-label">Stored Credentials</div>
            </div>
            <div class="card">
                <div class="stat-value" id="token-count">-</div>
                <div class="stat-label">Active Tokens</div>
            </div>
        </div>

        <div class="section">
            <h2>➕ Quick Actions</h2>
            <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));">
                <div class="card">
                    <h3>Register Agent</h3>
                    <div class="form-group">
                        <label>Name</label>
                        <input type="text" id="agent-name" placeholder="e.g., Content Generator">
                    </div>
                    <div class="form-group">
                        <label>Description</label>
                        <input type="text" id="agent-desc" placeholder="What does this agent do?">
                    </div>
                    <button class="btn" onclick="registerAgent()">Register</button>
                    <div id="agent-result" style="margin-top: 1rem;"></div>
                </div>
                <div class="card">
                    <h3>Store Credential</h3>
                    <div class="form-group">
                        <label>Agent ID</label>
                        <input type="text" id="cred-agent" placeholder="agent_...">
                    </div>
                    <div class="form-group">
                        <label>Name</label>
                        <input type="text" id="cred-name" placeholder="e.g., OpenAI API Key">
                    </div>
                    <div class="form-group">
                        <label>Value</label>
                        <input type="password" id="cred-value" placeholder="sk-...">
                    </div>
                    <button class="btn" onclick="storeCredential()">Store</button>
                    <div id="cred-result" style="margin-top: 1rem;"></div>
                </div>
            </div>
        </div>

        <div class="section">
            <h2>👥 Agents</h2>
            <div id="agents-list"></div>
        </div>

        <div class="section">
            <h2>📋 Recent Activity</h2>
            <div id="audit-logs"></div>
        </div>
    </div>

    <script>
        async function fetchStats() {
            try {
                const [agents, logs] = await Promise.all([
                    fetch("/api/agents").then(r => r.json()),
                    fetch("/api/audit/logs?limit=1").then(r => r.json())
                ]);
                document.getElementById("agent-count").textContent = agents.count;
                
                // Count credentials across all agents
                let credCount = 0;
                for (const agent of agents.agents) {
                    const creds = await fetch(`/api/credentials/${agent.id}`).then(r => r.json());
                    credCount += creds.count;
                }
                document.getElementById("cred-count").textContent = credCount;
                document.getElementById("token-count").textContent = "∞"; // Tokens are stateless
            } catch (e) {
                console.error("Failed to fetch stats:", e);
            }
        }

        async function fetchAgents() {
            try {
                const res = await fetch("/api/agents");
                const data = await res.json();
                const container = document.getElementById("agents-list");
                
                if (data.agents.length === 0) {
                    container.innerHTML = '<div class="empty-state">No agents registered yet</div>';
                    return;
                }
                
                let html = '<table><thead><tr><th>ID</th><th>Name</th><th>Description</th><th>Created</th></tr></thead><tbody>';
                for (const agent of data.agents) {
                    html += `<tr>
                        <td><code>${agent.id}</code></td>
                        <td>${agent.name}</td>
                        <td>${agent.description || '-'}</td>
                        <td>${new Date(agent.created_at).toLocaleDateString()}</td>
                    </tr>`;
                }
                html += '</tbody></table>';
                container.innerHTML = html;
            } catch (e) {
                console.error("Failed to fetch agents:", e);
            }
        }

        async function fetchLogs() {
            try {
                const res = await fetch("/api/audit/logs?limit=20");
                const data = await res.json();
                const container = document.getElementById("audit-logs");
                
                if (data.logs.length === 0) {
                    container.innerHTML = '<div class="empty-state">No activity yet</div>';
                    return;
                }
                
                let html = '';
                for (const log of data.logs) {
                    const statusClass = log.status === 'success' ? 'badge-success' : 'badge-danger';
                    html += `<div class="log-entry">
                        <span class="log-time">${new Date(log.timestamp).toLocaleTimeString()}</span>
                        <span class="badge ${statusClass}">${log.status}</span>
                        <span class="log-action">${log.action}</span>
                        <span style="color: var(--text-muted);">${log.agent_id || 'system'}</span>
                    </div>`;
                }
                container.innerHTML = html;
            } catch (e) {
                console.error("Failed to fetch logs:", e);
            }
        }

        async function registerAgent() {
            const name = document.getElementById("agent-name").value;
            const desc = document.getElementById("agent-desc").value;
            if (!name) return alert("Name required");
            
            try {
                const res = await fetch("/api/agents/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ name, description: desc })
                });
                const data = await res.json();
                document.getElementById("agent-result").innerHTML = 
                    `<span class="badge badge-success">Created!</span> ID: <code>${data.agent_id}</code>`;
                fetchAgents();
                fetchStats();
            } catch (e) {
                document.getElementById("agent-result").innerHTML = 
                    `<span class="badge badge-danger">Failed</span>`;
            }
        }

        async function storeCredential() {
            const agentId = document.getElementById("cred-agent").value;
            const name = document.getElementById("cred-name").value;
            const value = document.getElementById("cred-value").value;
            if (!agentId || !name || !value) return alert("All fields required");
            
            try {
                const res = await fetch("/api/credentials/store", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ agent_id: agentId, name, value })
                });
                const data = await res.json();
                document.getElementById("cred-result").innerHTML = 
                    `<span class="badge badge-success">Stored!</span> ID: <code>${data.credential_id}</code>`;
                fetchStats();
            } catch (e) {
                document.getElementById("cred-result").innerHTML = 
                    `<span class="badge badge-danger">Failed</span>`;
            }
        }

        // Initial load
        fetchStats();
        fetchAgents();
        fetchLogs();
        setInterval(fetchLogs, 5000); // Refresh logs every 5s
    </script>
</body>
</html>
'''

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return dashboard_html

@app.get("/health")
def health():
    return {"status": "healthy", "version": "1.0.0"}

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
