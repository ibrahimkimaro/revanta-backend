"""ROVANTA AI Assistant Router — Direct Multi-Provider Chat, Live Monitoring, Benchmarking & Admin Configuration."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.engine import (
    clean_ai_text,
    discover_ollama,
    generate_rovanta_reply,
    load_ai_config,
    mask_ai_config,
    save_ai_config,
)
from app.ai.knowledge import relevant_knowledge
from app.ai.live_context import build_live_rovanta_context
from app.auth import get_current_user, get_user_from_token_str
from app.database import get_db
from app.models import User
from app.routers.admin import record_audit, require_admin

router = APIRouter(prefix="/api/ai", tags=["ai"])

# Lightweight in-process AI telemetry ring buffer (privacy-safe: stores no PII)
_AI_USAGE_LOGS: deque[dict[str, Any]] = deque(maxlen=100)
_AI_PROVIDER_COUNTS: dict[str, int] = {"ollama": 0, "gemini": 0, "huggingface": 0, "fallback": 0}


class ChatTurn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(min_length=1, max_length=2000)


class AiChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    history: list[ChatTurn] = Field(default_factory=list)


class AiConsentRequest(BaseModel):
    granted: bool


class AdminAiConfigUpdate(BaseModel):
    provider: str = Field(pattern="^(auto|ollama|gemini|huggingface)$")
    ollama: dict[str, Any] | None = None
    gemini: dict[str, Any] | None = None
    huggingface: dict[str, Any] | None = None


class AdminBenchmarkRequest(BaseModel):
    model: str = Field(min_length=1, max_length=120)
    prompt: str = Field(default="Introduce ROVANTA Tanzania in one concise sentence.", max_length=400)
    endpoint: str | None = None


async def _optional_current_user(
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> User | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        return None
    try:
        return await get_user_from_token_str(token, db)
    except Exception:
        return None


@router.post("/chat")
async def ai_chat(
    payload: AiChatRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(_optional_current_user),
):
    """
    Direct, intelligent ROVANTA AI assistant endpoint.
    Works for both signed-in users (with strictly scoped personal context) and public visitors.
    """
    knowledge_block = relevant_knowledge(payload.message)
    live_context, quick_links = await build_live_rovanta_context(db, payload.message, current_user)
    system_prompt = f"{knowledge_block}\n\n{live_context}"

    result = await generate_rovanta_reply(
        db=db,
        system_prompt=system_prompt,
        user_message=payload.message,
        history=[{"role": h.role, "content": h.content} for h in payload.history],
        current_user=current_user,
        enable_tools=True,
    )

    prov = result.get("provider", "fallback")
    _AI_PROVIDER_COUNTS[prov] = _AI_PROVIDER_COUNTS.get(prov, 0) + 1
    _AI_USAGE_LOGS.appendleft(
        {
            "at": datetime.now(timezone.utc).isoformat(),
            "user_name": current_user.full_name if current_user else "Public Visitor",
            "user_role": (
                "admin"
                if (current_user and current_user.is_admin)
                else (current_user.account_type if current_user else "guest")
            ),
            "provider": prov,
            "model": result.get("model", "unknown"),
            "latency_ms": result.get("latency_ms", 0),
            "prompt_preview": payload.message[:90],
            "ok": prov != "fallback",
        }
    )

    return {
        "reply": result["reply"],
        "provider": prov,
        "model": result["model"],
        "latency_ms": result["latency_ms"],
        "a2ui": result.get("a2ui") or [],
        "tools_used": result.get("tools_used") or [],
        "quick_links": quick_links if not result.get("a2ui") else [],
    }


@router.post("/consent")
async def set_ai_sensitive_consent(
    payload: AiConsentRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Grant or revoke ROVANTA AI permission to read the user's sensitive account details."""
    prefs = dict(current_user.preferences or {})
    prefs["ai_sensitive_access"] = bool(payload.granted)
    current_user.preferences = prefs
    await db.commit()
    return {"ok": True, "ai_sensitive_access": bool(payload.granted)}


@router.get("/health")
async def ai_health(db: AsyncSession = Depends(get_db)):
    """Check availability of Local Ollama, Google Gemini, and Hugging Face providers."""
    cfg = await load_ai_config(db)
    ollama_url, ollama_models = await discover_ollama((cfg.get("ollama") or {}).get("base_url") or "")
    return {
        "active_provider": cfg.get("provider", "auto"),
        "ollama": {
            "reachable": bool(ollama_url),
            "url": ollama_url,
            "configured_model": (cfg.get("ollama") or {}).get("model"),
            "installed_models": ollama_models,
        },
        "gemini": {
            "configured": bool(((cfg.get("gemini") or {}).get("api_key") or "").strip()),
            "model": (cfg.get("gemini") or {}).get("model"),
        },
        "huggingface": {
            "configured": bool(((cfg.get("huggingface") or {}).get("api_key") or "").strip()),
            "model": (cfg.get("huggingface") or {}).get("model"),
        },
    }


@router.get("/admin/monitoring")
async def admin_ai_monitoring(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Comprehensive AI Monitoring & Provider Control payload for Admin Panel."""
    cfg = await load_ai_config(db)
    ollama_url, ollama_models = await discover_ollama((cfg.get("ollama") or {}).get("base_url") or "")

    # Fetch rich local model details (size, family, loaded status) when Ollama is reachable
    detailed_models: list[dict[str, Any]] = []
    running_names: set[str] = set()
    if ollama_url:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                tags_resp = await client.get(f"{ollama_url}/api/tags")
                ps_resp = await client.get(f"{ollama_url}/api/ps")
                if ps_resp.status_code == 200:
                    running_names = {m.get("name", "") for m in (ps_resp.json().get("models") or [])}
                if tags_resp.status_code == 200:
                    for m in tags_resp.json().get("models") or []:
                        name = m.get("name", "")
                        details = m.get("details") or {}
                        detailed_models.append(
                            {
                                "name": name,
                                "size_gb": round((m.get("size") or 0) / (1024**3), 2),
                                "parameter_size": details.get("parameter_size") or "unknown",
                                "quantization": details.get("quantization_level") or "",
                                "family": details.get("family") or "",
                                "is_loaded": name in running_names,
                                "is_active": name == (cfg.get("ollama") or {}).get("model"),
                            }
                        )
        except Exception:
            detailed_models = [{"name": n, "size_gb": 0, "is_loaded": False, "is_active": False} for n in ollama_models]

    logs = list(_AI_USAGE_LOGS)
    total_requests = len(logs)
    avg_latency_ms = int(sum(l["latency_ms"] for l in logs) / total_requests) if total_requests else 0
    success_rate = (
        round((sum(1 for l in logs if l["ok"]) / total_requests) * 100, 1) if total_requests else 100.0
    )

    return {
        "config": mask_ai_config(cfg),
        "ollama": {
            "reachable": bool(ollama_url),
            "url": ollama_url,
            "models": detailed_models,
        },
        "stats": {
            "total_requests": total_requests,
            "avg_latency_ms": avg_latency_ms,
            "success_rate": success_rate,
            "provider_counts": dict(_AI_PROVIDER_COUNTS),
        },
        "recent_logs": logs[:30],
    }


@router.get("/admin/config")
async def admin_get_ai_config(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    cfg = await load_ai_config(db)
    ollama_url, ollama_models = await discover_ollama((cfg.get("ollama") or {}).get("base_url") or "")
    return {
        "config": mask_ai_config(cfg),
        "ollama_reachable": bool(ollama_url),
        "ollama_url": ollama_url,
        "installed_ollama_models": ollama_models,
    }


@router.put("/admin/config")
async def admin_update_ai_config(
    payload: AdminAiConfigUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    saved = await save_ai_config(db, payload.model_dump(exclude_none=True), admin_id=admin.id)
    await record_audit(
        db,
        admin,
        action="AI_CONFIG_UPDATED",
        entity_type="platform_setting",
        entity_id="ai_config",
        summary=f"Updated ROVANTA AI provider configuration (active: {saved.get('provider')})",
        meta={"provider": saved.get("provider")},
    )
    await db.commit()
    return {"ok": True, "config": mask_ai_config(saved)}


@router.post("/admin/benchmark")
async def admin_benchmark_local_model(
    payload: AdminBenchmarkRequest,
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Live benchmark a local Ollama model (latency, tokens/sec, sample reply)."""
    cfg = await load_ai_config(db)
    ollama_url, _ = await discover_ollama(payload.endpoint or (cfg.get("ollama") or {}).get("base_url") or "")
    if not ollama_url:
        raise HTTPException(status_code=503, detail="Local Ollama is not reachable on port 11434.")

    started = time.perf_counter()
    req_body: dict[str, Any] = {
        "model": payload.model,
        "messages": [{"role": "user", "content": payload.prompt}],
        "stream": False,
        "keep_alive": "15m",
        "options": {"temperature": 0.2, "num_predict": 120, "num_ctx": 2048},
    }
    if "qwen3" in payload.model.lower():
        req_body["think"] = False

    try:
        async with httpx.AsyncClient(timeout=90.0) as client:
            resp = await client.post(f"{ollama_url}/api/chat", json=req_body)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Benchmark failed for {payload.model}: {str(exc)[:180]}")

    wall_sec = time.perf_counter() - started
    eval_count = int(data.get("eval_count") or 0)
    eval_dur_sec = (data.get("eval_duration") or 0) / 1e9
    tok_per_sec = round(eval_count / eval_dur_sec, 1) if eval_dur_sec > 0 else 0.0
    reply = clean_ai_text((data.get("message") or {}).get("content") or "")

    return {
        "ok": True,
        "model": payload.model,
        "endpoint": ollama_url,
        "duration_seconds": round(wall_sec, 2),
        "tokens_generated": eval_count,
        "tokens_per_second": tok_per_sec,
        "reply": reply,
    }


@router.post("/admin/test")
async def admin_test_ai(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    result = await generate_rovanta_reply(
        db=db,
        system_prompt="You are ROVANTA AI. Reply concisely in one short sentence.",
        user_message="Confirm you are online for ROVANTA Tanzania.",
        max_tokens=80,
        strict_provider=True,
        enable_tools=False,
    )
    if result.get("provider") == "fallback":
        raise HTTPException(
            status_code=503,
            detail=f"Selected AI provider failed: {'; '.join(result.get('provider_errors') or [])}",
        )
    return {
        "ok": True,
        "provider": result["provider"],
        "model": result["model"],
        "latency_ms": result["latency_ms"],
        "reply": result["reply"],
    }
