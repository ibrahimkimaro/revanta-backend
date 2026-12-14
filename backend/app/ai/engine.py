"""
ROVANTA Direct Multi-Provider AI Engine (Local Ollama, Google Gemini, Hugging Face).

Zero MCP subprocess interception — builds a single enriched system prompt with hot-reloaded
ROVANTA knowledge + live privacy-scoped DB context and calls the active LLM directly via async HTTP.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.tools import AGENT_TOOL_DEFINITIONS, execute_agent_tool
from app.config import settings
from app.models import PlatformSetting, User

log = logging.getLogger("rovanta.ai")

_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.S | re.I)
_THINK_TAIL = re.compile(r"^.*?</think>", re.S | re.I)

_cached_ai_config: dict[str, Any] | None = None


def clean_ai_text(text: str) -> str:
    """Strip internal reasoning tags and markdown clutter (**, *, `, leading - bullets) for natural prose."""
    if not text:
        return ""
    cleaned = _THINK_BLOCK.sub("", text)
    cleaned = _THINK_TAIL.sub("", cleaned)
    # Remove markdown bold/italic/code/headings cleanly
    cleaned = re.sub(r"\*\*(.+?)\*\*", r"\1", cleaned)
    cleaned = re.sub(r"__(.+?)__", r"\1", cleaned)
    cleaned = re.sub(r"(?<!\w)\*(?!\s)(.+?)(?<!\s)\*(?!\w)", r"\1", cleaned)
    cleaned = re.sub(r"`([^`]+)`", r"\1", cleaned)
    cleaned = re.sub(r"(?m)^\s*#{1,6}\s+", "", cleaned)
    # Convert leading "- " or "* " bullet lines into clean natural lines without hyphens
    cleaned = re.sub(r"(?m)^\s*[-*•]\s+", "", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def get_default_ai_config() -> dict[str, Any]:
    return {
        "provider": (settings.ai_provider or "auto").strip().lower(),
        "ollama": {
            "base_url": settings.ollama_base_url or "http://host.docker.internal:11434",
            "model": settings.ollama_model or "qwen3.5:7b",
        },
        "gemini": {
            "api_key": settings.gemini_api_key or "",
            "model": settings.gemini_model or "gemini-3.5-flash-lite",
            "base_url": settings.gemini_base_url or "https://generativelanguage.googleapis.com/v1beta/openai/",
        },
        "huggingface": {
            "api_key": settings.huggingface_api_token or "",
            "model": settings.huggingface_model or "Qwen/Qwen2.5-72B-Instruct",
            "base_url": settings.huggingface_base_url or "https://router.huggingface.co/v1",
        },
        "limits": {
            "max_tokens_per_reply": int(settings.ai_max_tokens or 1024),
            "temperature": 0.3,
            "rate_limit_rpm_per_user": 12,
            "guest_rpm_limit": 6,
            "daily_token_limit_per_user": 60000,
            "monthly_token_limit_per_user": 600000,
        },
    }


async def load_ai_config(db: AsyncSession) -> dict[str, Any]:
    global _cached_ai_config
    default = get_default_ai_config()
    try:
        row = (
            await db.execute(select(PlatformSetting).where(PlatformSetting.key == "ai_config"))
        ).scalar_one_or_none()
        if row and isinstance(row.value, dict):
            merged: dict[str, Any] = {**default, **row.value}
            for sub in ("ollama", "gemini", "huggingface", "limits"):
                sub_val = dict(default[sub])
                if isinstance(row.value.get(sub), dict):
                    for k, v in row.value[sub].items():
                        # Keep env API key if DB stored empty string
                        if k == "api_key" and not v and sub_val.get("api_key"):
                            continue
                        sub_val[k] = v
                merged[sub] = sub_val
            _cached_ai_config = merged
            return merged
    except Exception as exc:
        log.warning("Could not load ai_config from DB: %s", exc)
    _cached_ai_config = default
    return default


async def save_ai_config(db: AsyncSession, new_cfg: dict[str, Any], admin_id=None) -> dict[str, Any]:
    global _cached_ai_config
    existing = await load_ai_config(db)
    merged: dict[str, Any] = {
        "provider": (new_cfg.get("provider") or existing["provider"] or "auto").strip().lower(),
    }
    for sub in ("ollama", "gemini", "huggingface", "limits"):
        cur = dict(existing.get(sub) or {})
        inc = new_cfg.get(sub) if isinstance(new_cfg.get(sub), dict) else {}
        for k, v in inc.items():
            # Preserve existing secret if masked placeholder was sent back
            if k == "api_key" and isinstance(v, str) and ("***" in v or v == ""):
                continue
            cur[k] = v
        merged[sub] = cur

    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "ai_config"))
    ).scalar_one_or_none()
    if row:
        row.value = merged
        row.updated_by = admin_id
    else:
        db.add(PlatformSetting(key="ai_config", value=merged, updated_by=admin_id))
    await db.commit()
    _cached_ai_config = merged
    return merged


def mask_ai_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return config safe for Admin UI (never sends raw API keys back to browser)."""
    out = {
        "provider": cfg.get("provider", "auto"),
        "limits": dict(cfg.get("limits") or get_default_ai_config()["limits"]),
    }
    for sub in ("ollama", "gemini", "huggingface"):
        d = dict(cfg.get(sub) or {})
        if "api_key" in d:
            raw = str(d["api_key"] or "")
            d["has_api_key"] = bool(raw.strip())
            d["api_key"] = f"{raw[:5]}***{raw[-4:]}" if len(raw) > 10 else ("***" if raw else "")
        out[sub] = d
    return out


async def discover_gemini_models(api_key: str) -> dict[str, Any]:
    """Return Gemini models enabled for this key, with Google-reported context limits."""
    key = (api_key or "").strip()
    if not key:
        return {"ok": False, "error": "Gemini API key is not configured.", "models": []}

    url = "https://generativelanguage.googleapis.com/v1beta/models"
    headers = {"x-goog-api-key": key}
    page_token: str | None = None
    discovered: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            for _ in range(100):
                params: dict[str, Any] = {"pageSize": 100}
                if page_token:
                    params["pageToken"] = page_token
                resp = await client.get(url, params=params, headers=headers)
                if resp.status_code >= 400:
                    return {
                        "ok": False,
                        "error": f"Google API HTTP {resp.status_code}: {resp.text[:220]}",
                        "models": [],
                    }
                data = resp.json()
                for model_data in data.get("models") or []:
                    raw_name = str(model_data.get("name") or "")
                    model_id = raw_name.removeprefix("models/")
                    if (
                        "generateContent" not in (model_data.get("supportedGenerationMethods") or [])
                        or "gemini" not in model_id.lower()
                    ):
                        continue
                    discovered.append(
                        {
                            "id": model_id,
                            "display_name": model_data.get("displayName") or model_id,
                            "description": (model_data.get("description") or "")[:160],
                            "input_token_limit": int(model_data.get("inputTokenLimit") or 0),
                            "output_token_limit": int(model_data.get("outputTokenLimit") or 0),
                            "version": model_data.get("version") or "",
                            "tier": (
                                "pro"
                                if "pro" in model_id.lower()
                                else ("lite" if "lite" in model_id.lower() else "flash")
                            ),
                        }
                    )
                page_token = data.get("nextPageToken")
                if not page_token:
                    break
            else:
                return {"ok": False, "error": "Google returned too many Gemini model pages.", "models": []}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:180], "models": []}

    discovered.sort(
        key=lambda model_data: (
            0 if model_data["tier"] == "pro" else 1,
            0 if "3." in model_data["id"] else (1 if "2.5" in model_data["id"] else 2),
            model_data["id"],
        )
    )
    return {"ok": True, "count": len(discovered), "models": discovered}


async def discover_ollama(configured_url: str = "") -> tuple[str | None, list[str]]:
    """Probe local Ollama endpoints (Docker bridge + localhost) and return (reachable_url, model_names)."""
    candidates = [
        configured_url.strip(),
        settings.ollama_base_url.strip(),
        "http://host.docker.internal:11434",
        "http://127.0.0.1:11434",
        "http://localhost:11434",
        "http://172.17.0.1:11434",
    ]
    seen: set[str] = set()
    async with httpx.AsyncClient(timeout=2.0) as client:
        for url in candidates:
            if not url or url in seen:
                continue
            seen.add(url)
            try:
                resp = await client.get(f"{url.rstrip('/')}/api/tags")
                if resp.status_code == 200:
                    data = resp.json()
                    models = [m.get("name", "") for m in (data.get("models") or []) if m.get("name")]
                    return url.rstrip("/"), models
            except Exception:
                continue
    return None, []


async def _call_ollama_turn(
    messages: list[dict[str, Any]],
    cfg: dict[str, Any],
    max_tokens: int,
    temperature: float = 0.3,
    tools: list[dict[str, Any]] | None = None,
) -> tuple[str, list[dict[str, Any]], str, dict[str, int]]:
    o = cfg.get("ollama") or {}
    base_url, installed = await discover_ollama(o.get("base_url") or "")
    if not base_url:
        raise RuntimeError("Local Ollama is not reachable on port 11434.")
    model = (o.get("model") or "qwen2.5:7b").strip()
    if installed and model not in installed:
        preferred = [m for m in installed if not any(e in m.lower() for e in ("embed", "nomic"))]
        if preferred:
            model = preferred[0]

    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "keep_alive": "15m",
        "options": {
            "temperature": temperature,
            "num_predict": min(max_tokens, 420),
            "num_ctx": 4096,
        },
    }
    if tools:
        payload["tools"] = tools
    if "qwen3" in model.lower():
        payload["think"] = False

    async with httpx.AsyncClient(timeout=float(settings.ai_timeout_seconds)) as client:
        resp = await client.post(f"{base_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
        msg = data.get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        text = clean_ai_text(msg.get("content") or "")
        prompt_tokens = int(data.get("prompt_eval_count") or 0)
        completion_tokens = int(data.get("eval_count") or 0)
        return text, tool_calls, model, {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }


async def _call_openai_compat_turn(
    *,
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    max_tokens: int,
    temperature: float = 0.3,
    provider_label: str,
    tools: list[dict[str, Any]] | None = None,
) -> tuple[str, list[dict[str, Any]], str, dict[str, int]]:
    if not api_key or not api_key.strip():
        raise RuntimeError(f"{provider_label} API key is not configured.")
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key.strip()}",
        "Content-Type": "application/json",
    }
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    try:
        async with httpx.AsyncClient(timeout=float(settings.ai_timeout_seconds)) as client:
            resp = await client.post(endpoint, headers=headers, json=payload)
    except httpx.ConnectError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            async with httpx.AsyncClient(timeout=float(settings.ai_timeout_seconds), verify=False) as client:
                resp = await client.post(endpoint, headers=headers, json=payload)
        else:
            raise

    if resp.status_code >= 400:
        raise RuntimeError(f"{provider_label} HTTP {resp.status_code}: {resp.text[:240]}")
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError(f"{provider_label} returned no choices.")
    msg = choices[0].get("message") or {}
    tool_calls = msg.get("tool_calls") or []
    text = clean_ai_text(msg.get("content") or "")
    usage = data.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    return text, tool_calls, model, {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": int(usage.get("total_tokens") or (prompt_tokens + completion_tokens)),
    }


def _parse_tool_call(tc: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    call_id = str(tc.get("id") or f"call_{int(time.time() * 1000)}")
    fn = tc.get("function") or {}
    name = str(fn.get("name") or "")
    raw_args = fn.get("arguments")
    if isinstance(raw_args, dict):
        args = raw_args
    elif isinstance(raw_args, str) and raw_args.strip():
        try:
            args = json.loads(raw_args)
        except Exception:
            args = {}
    else:
        args = {}
    return call_id, name, args


async def _run_provider_agent_loop(
    *,
    prov: str,
    cfg: dict[str, Any],
    base_messages: list[dict[str, Any]],
    budget: int,
    temperature: float,
    db: AsyncSession,
    current_user: User | None,
    enable_tools: bool,
) -> tuple[str, str, list[dict[str, Any]], list[str], dict[str, int]]:
    messages = list(base_messages)
    a2ui_messages: list[dict[str, Any]] = []
    tools_used: list[str] = []
    tools_arg = AGENT_TOOL_DEFINITIONS if enable_tools else None
    used_model = "unknown"
    total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    for step in range(3):
        if prov == "ollama":
            text, tool_calls, used_model, step_usage = await _call_ollama_turn(
                messages, cfg, budget, temperature=temperature, tools=tools_arg if step < 2 else None
            )
        elif prov == "gemini":
            g = cfg.get("gemini") or {}
            text, tool_calls, used_model, step_usage = await _call_openai_compat_turn(
                base_url=g.get("base_url") or "https://generativelanguage.googleapis.com/v1beta/openai/",
                api_key=g.get("api_key") or "",
                model=g.get("model") or "gemini-3.5-flash-lite",
                messages=messages,
                max_tokens=budget,
                temperature=temperature,
                provider_label="Gemini",
                tools=tools_arg if step < 2 else None,
            )
        elif prov == "huggingface":
            hf = cfg.get("huggingface") or {}
            text, tool_calls, used_model, step_usage = await _call_openai_compat_turn(
                base_url=hf.get("base_url") or "https://router.huggingface.co/v1",
                api_key=hf.get("api_key") or "",
                model=hf.get("model") or "Qwen/Qwen2.5-72B-Instruct",
                messages=messages,
                max_tokens=budget,
                temperature=temperature,
                provider_label="Hugging Face",
                tools=tools_arg if step < 2 else None,
            )
        else:
            raise RuntimeError(f"Unsupported provider: {prov}")

        total_usage["prompt_tokens"] += step_usage.get("prompt_tokens", 0)
        total_usage["completion_tokens"] += step_usage.get("completion_tokens", 0)
        total_usage["total_tokens"] += step_usage.get("total_tokens", 0)

        if tool_calls and enable_tools and step < 2:
            # Append assistant tool-call turn + execute each DB tool sequentially on the shared session
            assistant_msg: dict[str, Any] = {"role": "assistant", "content": text or "", "tool_calls": tool_calls}
            messages.append(assistant_msg)
            for tc in tool_calls[:4]:
                call_id, fn_name, fn_args = _parse_tool_call(tc)
                if not fn_name:
                    continue
                result_dict, ui_msgs = await execute_agent_tool(fn_name, fn_args, db, current_user)
                tools_used.append(fn_name)
                if ui_msgs:
                    a2ui_messages.extend(ui_msgs)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": fn_name,
                        "content": json.dumps(result_dict, ensure_ascii=False),
                    }
                )
            continue

        if text:
            return text, used_model, a2ui_messages, tools_used, total_usage
        raise RuntimeError(f"{prov} returned an empty message.")

    raise RuntimeError(f"{prov} exceeded max tool steps without final reply.")


async def generate_rovanta_reply(
    *,
    db: AsyncSession,
    system_prompt: str,
    user_message: str,
    history: list[dict[str, str]] | None = None,
    max_tokens: int | None = None,
    strict_provider: bool = False,
    current_user: User | None = None,
    enable_tools: bool = True,
) -> dict[str, Any]:
    """
    Generate a direct agent reply with native DB tool calling + declarative A2UI surface output.
    """
    started = time.perf_counter()
    cfg = await load_ai_config(db)
    limits = cfg.get("limits") or {}
    budget = max_tokens or int(limits.get("max_tokens_per_reply") or settings.ai_max_tokens)
    temperature = float(limits.get("temperature", 0.3))

    messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
    for item in (history or [])[-8:]:
        role = item.get("role")
        content = (item.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": user_message.strip()})

    preferred = (cfg.get("provider") or "auto").lower()
    if preferred == "auto":
        order = ["ollama", "gemini", "huggingface"]
    elif strict_provider:
        order = [preferred]
    else:
        order = [preferred] + [p for p in ("ollama", "gemini", "huggingface") if p != preferred]

    errors: list[str] = []
    for prov in order:
        try:
            reply, used_model, a2ui_msgs, tools_used, usage = await _run_provider_agent_loop(
                prov=prov,
                cfg=cfg,
                base_messages=messages,
                budget=budget,
                temperature=temperature,
                db=db,
                current_user=current_user,
                enable_tools=enable_tools,
            )
            return {
                "reply": reply,
                "provider": prov,
                "model": used_model,
                "latency_ms": int((time.perf_counter() - started) * 1000),
                "a2ui": a2ui_msgs,
                "tools_used": tools_used,
                "usage": usage,
            }
        except Exception as exc:
            log.warning("ROVANTA AI provider '%s' failed: %s", prov, exc)
            errors.append(f"{prov}: {str(exc)[:180]}")

    fallback_reply = (
        "I'm ROVANTA AI. I'm currently reconnecting to the language model, but you can explore "
        "verified vehicles across Tanzania, hire a Pro Driver, or verify your NIDA in Settings."
    )
    return {
        "reply": fallback_reply,
        "provider": "fallback",
        "model": "rovanta-offline-guide",
        "latency_ms": int((time.perf_counter() - started) * 1000),
        "a2ui": [],
        "tools_used": [],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "provider_errors": errors,
    }
