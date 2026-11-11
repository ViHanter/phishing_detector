import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field


@dataclass
class LlmSettings:
    # конфигурация через env: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY, LLM_TIMEOUT
    base_url: str = ""
    model: str = ""
    api_key: str = ""
    timeout: int = 60

    @classmethod
    def from_env(cls) -> "LlmSettings":
        return cls(
            base_url=os.environ.get("LLM_BASE_URL", "http://localhost:11434/v1"),
            model=os.environ.get("LLM_MODEL", "qwen2.5:3b-instruct"),
            api_key=os.environ.get("LLM_API_KEY", ""),
            timeout=int(os.environ.get("LLM_TIMEOUT", "60")),
        )


@dataclass
class LlmResult:
    text: str = ""
    errors: list[str] = field(default_factory=list)


def chat(
    messages: list[dict[str, str]],
    settings: LlmSettings | None = None,
    transport=None,
) -> LlmResult:
    result = LlmResult()
    settings = settings or LlmSettings.from_env()

    if not settings.base_url or not settings.model:
        result.errors.append("llm not configured")
        return result

    payload: dict[str, object] = {
        "model": settings.model,
        "messages": messages,
        "temperature": 0.1,
    }

    def default_transport(data: bytes, headers: dict[str, str]) -> str:
        req = urllib.request.Request(
            settings.base_url.rstrip("/") + "/chat/completions",
            data=data,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=settings.timeout) as response:
            return response.read().decode("utf-8")

    transport_fn = transport or default_transport
    headers = {"Content-Type": "application/json"}
    if settings.api_key:
        headers["Authorization"] = f"Bearer {settings.api_key}"

    try:
        raw = transport_fn(json.dumps(payload).encode("utf-8"), headers)
        parsed = json.loads(raw)
        result.text = parsed["choices"][0]["message"]["content"]
    except Exception as e:
        result.errors.append(f"llm call error {e}")
    return result
