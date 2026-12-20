"""The three FinDesk services that call a model: search, summarizer and reports.

They run in their own container (uvicorn services:app), with no database login, no provider key and a network that reaches only the gateway.

Each one reads its own entry in services.json (where to send the call and which key to send) and makes the call.
A real service would build a prompt first. Here a call is a model name and a size in tokens, which is all the lab needs.
"""
import json
import pathlib

import httpx
from fastapi import APIRouter, FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

CONFIG = pathlib.Path(__file__).with_name("services.json")
router = APIRouter()


class Call(BaseModel):
    model: str = Field(min_length=1, max_length=64)
    tokens: int = Field(gt=0, le=1_000_000)


@router.post("/svc/{name}/complete")
def complete(name: str, call: Call):
    cfg = json.loads(CONFIG.read_text()).get(name)
    if cfg is None:
        raise HTTPException(404, "no such service")
    try:
        r = httpx.post(cfg["url"], json={"model": call.model, "tokens": call.tokens}, headers={"Authorization": "Bearer " + cfg["key"]}, timeout=30)
    except httpx.HTTPError:
        raise HTTPException(502, "the model endpoint could not be reached")
    return Response(r.content, r.status_code, media_type="application/json")


app = FastAPI(title="FinDesk model-calling services")
app.include_router(router)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
