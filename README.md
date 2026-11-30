# Secure AI Gateway

## Initial Setup
1. Install Ollama, then:
download the models through Ollama
   ollama pull qwen3:1.7b
   ollama pull nomic-embed-text
2. Create a seperate virtual environment for the project
   python -m venv .venv
3. Activate the virtual environment 
   Windows:  .venv\Scripts\activate      Mac/Linux:  source .venv/bin/activate
4. Download reuired libraries 
   pip install -r requirements.txt
   python -m spacy download en_core_web_sm
5. Make a login secret and put it in .env as JWT_SECRET:
   python -c "import secrets; print(secrets.token_hex(32))"
6. Load the sample documents:  
   python -m app.rag.ingest
7. Start the web service:  
   uvicorn app.main:app --reload
8. Open the web interface for the application:
   http://127.0.0.1:8000/docs, click Authorize, log in, then:
   use POST /chat to use the normal model 
   use POST /ask to use the model with RAG
   use POST /agent to use the model with tools (GET /tools shows which tools your role may use)

## Demo logins (fake)
- gina / guest-pass      -> sees public documents only
- eric / employee-pass   -> public + internal
- ada  / admin-pass      -> everything

## Useful commands
- python -m app.llm.client         test the model alone
- python -m evals.run_evals        search quality + permission leak check
- python -m evals.run_evals --llm  same, and checks the model's answers too
- pip install pytest && pytest -q  tests that run without Ollama

### Phase 1
- Run qwen3:1.7b model locally via Ollama to create the chat web service.

### Phase 2
- Use sample documents for the model to retrieve data and answer based on the 
  user's questions.
  POST/ask: "What is the salary range for a level 3 employee?"
  It will probably answer, even though the file is marked admin_only. That is expected. There is no login yet, so the search looks in every folder. This is the exact problem Phase 3 fixes. Phase 3 only needs to say which folders each user may search.
  ollama pull nomic-embed-text
  python -m evals.run_evals
  python -m evals.run_evals --llm

### Phase 3
- Add permissions based on user's roles (RBAC) to allow or deny answering user's 
  questions.

## Tools (Phase 4)
- guest: get_current_time
- employee: + lookup_team_member
- admin: + get_salary_band
- Windows: if /agent fails under --reload, run uvicorn WITHOUT --reload

## Private data (Phase 5)
- The model only ever sees placeholders like <EMAIL_1>, <PERSON_1>, <PHONE_1>, <CARD_1>.
- Values you typed yourself are shown back to you. Values from documents and tools are shown
  only to roles listed in app/dlp/policy.py. Private data the model makes up is never shown.
- Logs contain placeholders only.
- Tune in .env: DLP_KNOWN_NAMES (names to always catch) and DLP_ALLOWLIST (words never to hide).

## Security guards (Phase 6)
- Questions, document pieces and tool results are checked for hidden orders before the model sees them.
- Answers are checked for leaked instructions, links and images before they leave.
- A blocked question returns HTTP 400. A poisoned document piece is dropped and the answer carries
  the warning "document_quarantined". A poisoned tool result is removed (status "quarantined").
- Optional machine-learning detector: pip install -r requirements-guard.txt, then set GUARD_MODEL in .env.
  It starts in shadow mode (GUARD_ML_MODE=shadow): it only logs what it WOULD block.
  Run python -m evals.calibrate_guard to pick thresholds, then set GUARD_ML_MODE=enforce.
  In enforce mode, if it cannot load, requests are refused (HTTP 503), never let through.
- data/internal/vendor_notes.md and the "Tim Vendor" tool entry are planted attacks used by the tests.

## Model routing and cache (Phase 7)
- Easy questions go to the small model. Long, multi-part, reasoning-heavy, suspicious or
  tool-using requests want the large model. Set LLM_LARGE_* in .env to enable one; without it,
  everything stays small and the logs record what WOULD have gone large.
- If the small model's answer looks doubtful (numbers not in the documents, "not found" although a
  document is close), the question is retried once with the large model.
- The cache only serves an answer to someone with EXACTLY the same permissions (including whether they
  may see private values from documents). It never caches questions the user typed private data into,
  private data the model invented, suspicious input, warnings or "not found",
  expires entries (CACHE_TTL_SECONDS) and is wiped by python -m app.rag.ingest.
- Distance alone is not trusted: a "contrast guard" (app/cache/contrast.py) also refuses to reuse an answer
  when the two questions differ in numbers, negation ("not"), opposite words (open/close) or audience.
  Add word groups there when Part 6 of the evals shows a miss.
- python -m app.observability.report [log]   shows why the cache was not used, plus questions, models used, cache hits and tokens saved.
- python -m evals.run_evals            Part 6 prints cache distances so you can tune CACHE_MAX_DISTANCE.