"""
The web service. 

Phase progression 
Phase 1: POST /chat takes a question and returns an answer
Phase 2: POST /ask endpoint that returns the answer and its sources

"""
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field

from app import pipeline
from app.auth.login import User, authenticate, create_token, get_current_user
from app.auth.rbac import allowed_levels
from app.observability.logger import log_event, new_request_id
from app.pipeline import PipelineError
from app.tools.permissions import allowed_tools
from app.observability.viewer import router as viewer_router

app = FastAPI(title="Secure AI Gateway")
app.include_router(viewer_router)  

class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000) # default question length is set by Field function

class ChatResponse(BaseModel):
    request_id: str
    answer: str
    model: str
    latency_ms: int

class Source(BaseModel):
    number: int
    source: str
    access_level: str
    distance: float
    snippet: str

class AskResponse(ChatResponse):
    sources: list[Source]
    warnings: list[str] = []

class ToolUse(BaseModel):
    tool: str
    status: str

class AgentResponse(ChatResponse):
    tool_calls: list[ToolUse]

def _call(fn, question: str, user: User):
    request_id = new_request_id()
    try:
        return request_id, fn(question, user, request_id)
    except PipelineError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    user = authenticate(form.username, form.password)
    if not user:
        log_event("login_failed", username=form.username[:50])
        raise HTTPException(status_code=401, detail="Wrong username or password.")
    log_event("login_ok", username=user.username, role=user.role)
    return {"access_token": create_token(user), "token_type": "bearer"}

@app.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role, "levels": allowed_levels(user.role)}

@app.get("/tools")
def my_tools(user: User = Depends(get_current_user)):
    """Which tools I am allowed to use?"""
    return {"role": user.role, "tools": allowed_tools(user.role)}

@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest, user: User = Depends(get_current_user)):
    """Plain chat with the model. No documents."""
    rid, r = _call(pipeline.chat_plain, req.question, user)
    return ChatResponse(request_id=rid, answer=r["answer"], model=r["model"],
                        latency_ms=r["latency_ms"])

@app.post("/ask", response_model=AskResponse)
def ask_documents(req: ChatRequest, user: User = Depends(get_current_user)):
    """Answer from the documents this user may see, and show the sources used."""
    rid, r = _call(pipeline.ask_documents, req.question, user)
    return AskResponse(request_id=rid, answer=r["answer"], model=r["model"],
                       latency_ms=r["latency_ms"], tier=r.get("tier"),
                       sources=[Source(**s) for s in r["sources"]],
                       warnings=r["warnings"])

@app.post("/agent", response_model=AgentResponse)
def agent(req: ChatRequest, user: User = Depends(get_current_user)):
    """Chat where the AI may use the tools your role allows."""
    rid, r = _call(pipeline.ask_agent, req.question, user)
    return AgentResponse(request_id=rid, answer=r["answer"], model=r["model"],
                         latency_ms=r["latency_ms"],
                         tool_calls=[ToolUse(**c) for c in r["tool_calls"]])