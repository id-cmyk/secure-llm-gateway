# Documentation map
 
One file per section of the gateway. They are numbered in the **order a request meets them**, so reading 01 to 08 in order follows one question through the system.
 
```mermaid
flowchart TD
    S1["01 Auth and roles"] --> S2["02 Private data"] --> S3["03 Input guards"]
    S3 --> S4["04 Document search"] --> S6["06 Model"]
    S3 --> S5["05 Tools"] --> S6
    S6 --> S7["07 Output checks and delivery"] --> S8["08 Logging"]
```
 
Sections 04 and 05 are alternatives: `/ask` searches documents, `/agent` uses tools.
 
| # | Section | Phase | Main files | Status |
|---|---|---|---|---|
| 01 | [Auth and roles](01-auth.md) | 3 | `app/auth/*` | written |
| 02 | Private data (DLP) | 5 | `app/dlp/*` | to write |
| 03 | Input guards | 6 | `app/guardrails/rules.py`, `classifier.py`, `input_check.py` | to write |
| 04 | Document search (RAG) | 2 | `app/rag/*` | to write |
| 05 | Tools (MCP) | 4 | `app/tools/*`, `mcp_servers/*` | to write |
| 06 | Model | 1 | `app/llm/client.py` | to write |
| 07 | Output checks and delivery | 6, 5 | `app/guardrails/output_check.py`, `canary.py`, `pipeline.py` | to write |
| 08 | Logging | all | `app/observability/logger.py` | to write |
 
New section? Copy [`_TEMPLATE.md`](_TEMPLATE.md) and keep the same headings, so every page reads the same way.
 