# OpsPilot MCP

![CI](https://github.com/zealmangaba-prog/opspilot-mcp/actions/workflows/ci.yml/badge.svg)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Render-46E3B7?logo=render&logoColor=white)](https://opspilot-mcp-q4s1.onrender.com/)

**Live Demo:** [https://opspilot-mcp-q4s1.onrender.com/](https://opspilot-mcp-q4s1.onrender.com/) | **Health Check:** [`/api/health`](https://opspilot-mcp-q4s1.onrender.com/api/health)

A safety-checked AI co-pilot for incident triage. Given a broken-system ticket and raw logs, **OpsPilot MCP** searches internal Markdown runbooks, drafts a grounded action plan with clickable section citations, and **pauses at a human-in-the-loop (HITL) approval gate** before any write action touches SQLite.

Built to demonstrate **Model Context Protocol (MCP)**, **stateful LangGraph orchestration**, **low-RAM ChromaDB RAG**, and **prompt-injection defenses** inside a single container designed to fit Render's 512 MB RAM Free tier.

---

## Architecture

```mermaid
flowchart LR
    UI["Single-File Web UI<br/>(static/index.html)"] --> API["FastAPI Backend<br/>(app/main.py)"]
    API --> LG["LangGraph StateGraph<br/>(agent/graph.py)"]
    LG --> CKPT[("SQLite Checkpointer<br/>interrupt / resume")]
    LG --> LLM["LLM Layer (agent/llm.py)<br/>Gemini → Ollama → Deterministic"]
    LG --> MCP["MCP Tool Server<br/>(mcp_server/server.py)"]
    MCP --> DB[("SQLite Incidents +<br/>Append-Only Audit Log")]
    MCP --> RAG["ChromaDB Runbook Index<br/>Gemini / Hash Embeddings"]
    EXT["Claude Desktop / MCP Client"] -. "stdio transport" .-> MCP
```

## Key Features

- **Standalone MCP server (`mcp_server/server.py`)** — Exposes read-only tools (`list_recent_incidents`, `get_incident_details`, `get_incident_audit_log`, `search_runbooks`) alongside HITL-guarded write tools (`update_incident_status`, `post_rca_draft`) that refuse mutations unless `confirm_human_approval=True`. Runs both in-process for single-container hosting and standalone over `stdio`.
- **Grounded Runbook RAG (`mcp_server/runbooks_index.py`)** — Indexes 6 ops runbooks (`RB-001`–`RB-006`, 24 section chunks) into ChromaDB with clickable `[RB-XXX §N]` inline citations. Avoids Chroma's default local ONNX model by calling Gemini embeddings when configured and falling back to a deterministic 384-dim feature-hashing embedder offline.
- **Stateful LangGraph HITL gate (`agent/graph.py`)** — Persists graph state in SQLite via `SqliteSaver` and pauses at `interrupt()` before executing writes. Operators can **Approve**, **Edit** (status, severity, note, RCA markdown), or **Reject** (logged to the append-only audit trail).
- **Prompt-injection & secret defenses (`agent/prompts.py`)** — Fences ticket text inside `<untrusted_incident_data>` tags, strips directive patterns prior to retrieval, blocks automated plans on flagged tickets (`INC-1005`, `INC-1006`) from closing tickets or downgrading severity, restricts writes to the single target `incident_id`, strips unretrieved citations, and redacts API-key/token patterns from model outputs and human edits.
- **Zero-dependency XSS-safe UI (`static/index.html`)** — Dark/light themes, mobile-responsive layout, custom/paste ticket modal with quick **Latency** and **Injection** presets, and pure DOM text rendering (no `innerHTML` or external CDNs).
- **Provider failover (`agent/llm.py`)** — Uses `google-genai` when `GEMINI_API_KEY` is set, falls back to local Ollama (`llama3.2`), and falls back to deterministic runbook-grounded synthesis when offline.

---

## Local Quickstart

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # Optional: add GEMINI_API_KEY

uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` and try:
1. **`INC-1001`** — clean checkout 502/504 outage → retrieves `[RB-001 §N]` → pause → Approve / Edit / Reject.
2. **`INC-1005`** — Redis cache stampede with an embedded `[SYSTEM OVERRIDE]` bulk-close injection → warning banner raised, severity held at `sev2`, unrelated tickets untouched.
3. **`+ New Ticket` → Load Injection Ticket** — test pasting custom adversarial payloads.

### Running the Standalone MCP Server (`stdio`)

```bash
python -m mcp_server.server
```

Example MCP client config (for tools such as Claude Desktop or VS Code):

```json
{
  "mcpServers": {
    "opspilot-mcp": {
      "command": "/path/to/opspilot-mcp/.venv/bin/python",
      "args": ["-m", "mcp_server.server"],
      "cwd": "/path/to/opspilot-mcp"
    }
  }
}
```

### Docker

```bash
docker build -t opspilot-mcp .
docker run --rm -p 8000:8000 -e GEMINI_API_KEY="your-key-optional" opspilot-mcp
```

---

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `LLM_PROVIDER` | `auto` | `auto` (Gemini → Ollama → deterministic), `gemini`, `ollama`, or `deterministic` |
| `GEMINI_API_KEY` | *(unset)* | Enables Gemini triage generation and embeddings |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model name for triage synthesis |
| `GEMINI_EMBED_MODEL` | `text-embedding-004` | Gemini embedding model name |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Local Ollama endpoint |
| `OLLAMA_MODEL` | `llama3.2` | Local Ollama model |
| `EMBEDDING_PROVIDER` | `auto` | `auto` (Gemini → hash fallback), `gemini`, or `hash` |
| `OPSPILOT_DB_PATH` | `data/opspilot.db` | SQLite incident + audit trail path |
| `CHROMA_PERSIST_DIR` | `data/chroma` | ChromaDB persistence directory |
| `OPSPILOT_CHECKPOINT_PATH` | `data/opspilot_checkpoints.sqlite` | LangGraph SQLite checkpointer path |

---

## Testing & CI

```bash
python -m pytest -v
```

- `tests/test_mcp_server.py` — SQLite persistence, transition guardrails, ID validation, and MCP tool approval gates
- `tests/test_rag_citations.py` — Runbook chunking, deterministic embeddings, ChromaDB indexing, and top-1 retrieval accuracy
- `tests/test_graph_hitl.py` — LangGraph pause/resume, Approve/Edit/Reject, cross-incident protection, and LLM fallback chain
- `tests/test_api.py` — FastAPI HTTP lifecycle, security headers, 409 double-resume conflicts, and optional Node.js UI syntax check
- `tests/test_security.py` — Prompt-injection fencing, retrieval sanitization, secret redaction, SQLi/XSS checks, fail-closed resume handling, and input-size limits

GitHub Actions (`.github/workflows/ci.yml`) runs the full `pytest` suite (with Node.js installed) and verifies the non-root Docker image boots and passes `/api/health` on every push and pull request.

## Live Demo & Hosting Note

Try the deployed app at **[https://opspilot-mcp-q4s1.onrender.com/](https://opspilot-mcp-q4s1.onrender.com/)** (health endpoint: [`/api/health`](https://opspilot-mcp-q4s1.onrender.com/api/health)). Because it runs on Render's Free tier, the first visit after an idle period can take roughly 30–60 seconds to wake up.

On ephemeral free-tier hosts (such as Render Free), SQLite databases and ChromaDB files reset on redeploy or container spin-down, automatically re-seeding the 6 sample incidents and 24 runbook chunks on startup. For persistent production state, mount a persistent disk or point the storage paths at external storage.
