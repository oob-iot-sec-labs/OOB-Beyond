"""Lazy LLM access shared by the multi-agent workers."""

import json
import os
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable, Iterator


_usage_callback: ContextVar[Callable[[dict[str, Any]], None] | None] = ContextVar(
    "llm_usage_callback", default=None,
)


@contextmanager
def capture_usage(callback: Callable[[dict[str, Any]], None]) -> Iterator[None]:
    """Capture successful calls in this context without changing response APIs."""
    token = _usage_callback.set(callback)
    try:
        yield
    finally:
        _usage_callback.reset(token)


def _usage(response: Any) -> dict[str, Any]:
    standard = getattr(response, "usage_metadata", None)
    standard = standard if isinstance(standard, dict) else {}
    metadata = getattr(response, "response_metadata", None)
    raw = metadata.get("token_usage") if isinstance(metadata, dict) else None
    raw = raw if isinstance(raw, dict) else {}

    def count(*values: Any) -> int | None:
        return next((value for value in values
                     if isinstance(value, int) and not isinstance(value, bool)
                     and value >= 0), None)

    details = standard.get("input_token_details")
    details = details if isinstance(details, dict) else {}
    raw_details = raw.get("prompt_tokens_details")
    raw_details = raw_details if isinstance(raw_details, dict) else {}
    return {
        "input_tokens": count(standard.get("input_tokens"), raw.get("prompt_tokens")),
        "output_tokens": count(standard.get("output_tokens"), raw.get("completion_tokens")),
        "total_tokens": count(standard.get("total_tokens"), raw.get("total_tokens")),
        "cached_tokens": count(details.get("cache_read"), raw_details.get("cached_tokens")),
        "raw_usage_metadata": standard if isinstance(getattr(response, "usage_metadata", None), dict) else None,
        "raw_token_usage": raw if isinstance(metadata, dict) and isinstance(metadata.get("token_usage"), dict) else None,
    }


def load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        if separator and key.strip() and key.strip() not in os.environ:
            os.environ[key.strip()] = value.strip().strip('"').strip("'")


def ask_llm(system_prompt: str, user_prompt: str, *, timeout: float | None = None) -> str:
    """Call the configured model and return text, failing clearly when unavailable."""
    if not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("OPENAI_API_KEY is not configured")
    try:
        from langchain_openai import ChatOpenAI
    except ImportError as exc:
        raise RuntimeError("install langchain-openai to enable LLM agents") from exc
    model_options = {
        "model": os.getenv("IOT_AUDIT_MODEL", "gpt-4.1-mini"),
        "temperature": 0,
        "base_url": os.getenv("OPENAI_BASE_URL") or None,
    }
    # Let compatible providers use their own default unless explicitly set.
    reasoning_effort = os.getenv("IOT_AUDIT_REASONING_EFFORT")
    if reasoning_effort:
        model_options["reasoning_effort"] = reasoning_effort
    if timeout is not None:
        model_options.update(timeout=timeout, max_retries=0)
    model = ChatOpenAI(**model_options)
    try:
        response = model.invoke([
            ("system", system_prompt),
            ("human", user_prompt),
        ])
    except Exception as exc:
        raise RuntimeError(f"LLM request failed: {exc}") from exc
    callback = _usage_callback.get()
    if callback is not None:
        callback(_usage(response))
    return str(response.content)


def ask_json(system_prompt: str, user_prompt: str, *, timeout: float | None = None) -> dict[str, Any]:
    content = ask_llm(
        system_prompt,
        user_prompt + "\nReturn only a valid JSON object. Do not use markdown fences.",
        **({"timeout": timeout} if timeout is not None else {}),
    )
    try:
        return json.loads(content)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"LLM returned invalid JSON: {exc}") from exc
