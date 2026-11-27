"""Load a Qwen3.5-4B URL classifier (base + optional LoRA adapter) and predict."""
from __future__ import annotations

import contextlib
import re
from urllib.parse import urlsplit
from pathlib import Path

from llm.url_classifier.train_qwen_url import DEFAULT_MODEL

LABEL_NAMES = {0: "safe", 1: "phishing"}

EXPLAIN_SYSTEM_PROMPT = (
    "Ты объясняешь решение классификатора URL. Используй только перечисленные факты. "
    "Запрещено упоминать поддомены или маскировку поддоменов, если subdomains: none. "
    "Запрещено упоминать токены входа, если login/secure-like tokens: none. "
    "Запрещено упоминать бренд, если brand tokens in host: none. "
    "Для класса phishing укажи 1-2 реально присутствующих факта: поддомены с дефисом, "
    "токены входа, длинные идентификаторы в пути. Для класса safe укажи 1-2 факта: "
    "короткий путь, отсутствие подозрительных токенов, бренд-токен в хосте, www. "
    "Если подходящих фактов нет, скажи, что это статистический сигнал модели без "
    "отчётливых структурных признаков риска. Одно короткое предложение на русском."
)

BRAND_TOKENS = (
    "sber", "sberbank", "google", "github", "amazon", "apple", "microsoft",
    "paypal", "facebook", "instagram", "linkedin", "netflix", "spotify",
    "youtube", "wikipedia", "telegram", "whatsapp",
)

SUSPICIOUS_TOKENS = (
    "login", "signin", "secure", "verify", "account", "pay", "auth",
    "recovery", "confirm", "reset",
)

UNSUPPORTED_REASON = (
    "Отчётливых структурных признаков риска нет; это статистический сигнал модели."
)


def _has_structural_risk_facts(url: str) -> bool:
    """Only facts that can really support a phishing rationale.

    Long ids, missing ``www.`` and a bare domain are deliberately excluded:
    the LoRA adapter learned them as shortcuts from the training data.
    """
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    labels = [label for label in host.split(".") if label]
    registered = ".".join(labels[-2:]) if len(labels) > 2 else host
    subdomains = labels[:-2]
    joined = " ".join(labels + [part for part in parsed.path.lower().split("/") if part])

    if any(token in joined for token in SUSPICIOUS_TOKENS):
        return True
    if subdomains and "-" in registered:
        return True
    return False


def _url_facts(url: str) -> str:
    """Structural facts used to ground Qwen's explanation in the actual URL."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    labels = [label for label in host.split(".") if label]
    if len(labels) > 2:
        registered = ".".join(labels[-2:])
        subdomains = labels[:-2]
    else:
        registered = host
        subdomains = []

    path_segments = [segment for segment in parsed.path.split("/") if segment]
    long_ids = [
        segment for segment in path_segments
        if len(segment) >= 10 and any(char.isdigit() for char in segment)
    ]
    brand_hits = [brand for brand in BRAND_TOKENS if any(brand in label for label in labels)]
    suspicious_hits = [
        token for token in SUSPICIOUS_TOKENS
        if any(token in label for label in labels + path_segments)
    ]
    query_keys = [part.split("=", 1)[0] for part in parsed.query.split("&") if part]

    facts = [
        f"registrable domain: {registered or 'none'}",
        f"subdomains: {', '.join(subdomains) if subdomains else 'none'}",
        f"www: {'yes' if host.startswith('www.') else 'no'}",
        f"path: {parsed.path[:100] or '/'}",
        f"path segments: {len(path_segments)}",
        f"hyphens in registrable domain: {registered.count('-')}",
        f"brand tokens in host: {', '.join(brand_hits) if brand_hits else 'none'}",
        f"login/secure-like tokens: {', '.join(suspicious_hits) if suspicious_hits else 'none'}",
        f"long alphanumeric ids in path: {len(long_ids)}",
        f"query params: {', '.join(query_keys) if query_keys else 'none'}",
    ]
    return "\n".join("- " + fact for fact in facts)


def _clean_reason(text: object) -> str:
    """Keep one short sentence, safe to render in HTML."""
    value = " ".join(str(text).split())
    for prefix in ("Объяснение:", "Ответ:", "Reason:"):
        if value.startswith(prefix):
            value = value[len(prefix):].strip()
    value = value.strip('"').strip()
    match = re.match(r"^.+?[.!?](?=\s|$)", value)
    if match:
        value = match.group(0)
    if len(value) > 180:
        value = value[:180].rsplit(" ", 1)[0].rstrip(" ,;:-") + "…"
    return value


class UrlClassifier:
    def __init__(self, base_model: str = DEFAULT_MODEL, adapter: str | Path | None = None, load_4bit: bool = True):
        import torch
        from transformers import AutoTokenizer, BitsAndBytesConfig

        from llm.url_classifier.train_qwen_url import load_auto_model

        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(base_model, trust_remote_code=True)
        if self.tokenizer.pad_token is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

        kwargs: dict = {"trust_remote_code": True}
        if torch.cuda.is_available():
            kwargs["device_map"] = {"": 0}
        if load_4bit:
            kwargs["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=torch.bfloat16,
            )
        else:
            kwargs["torch_dtype"] = torch.bfloat16

        model = load_auto_model(base_model, **kwargs)
        if adapter:
            from peft import PeftModel

            model = PeftModel.from_pretrained(model, str(adapter))
        model.eval()
        self.model = model
        self.device = next(model.parameters()).device
        self.max_url_chars = 256
        self.max_seq_len = 128

        from llm.url_classifier.train_qwen_url import label_token_ids

        self.label_ids = label_token_ids(self.tokenizer, self.max_url_chars)

    def explain(self, url: str, verdict: str, probability: float) -> str:
        """Generate a short Russian rationale with the base Qwen model.

        The LoRA adapter is disabled for this pass: it was trained to emit only
        the label token, so letting it continue generation produces degenerate
        text. The classification itself still uses the adapter.
        """
        messages = [
            {"role": "system", "content": EXPLAIN_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"URL: {url[:self.max_url_chars]}\n"
                    f"Класс: {verdict}\n"
                    f"Факты:\n{_url_facts(url)}\n"
                    "Объяснение:"
                ),
            },
        ]
        try:
            prompt = self.tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
            )
        except TypeError:
            prompt = self.tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
        enc = self.tokenizer(
            prompt, return_tensors="pt", add_special_tokens=False
        ).to(self.device)

        disable_adapter = getattr(self.model, "disable_adapter", None)
        adapter_context = (
            disable_adapter() if callable(disable_adapter) else contextlib.nullcontext()
        )
        with self.torch.no_grad(), adapter_context:
            output = self.model.generate(
                **enc,
                max_new_tokens=48,
                do_sample=False,
                pad_token_id=self.tokenizer.eos_token_id,
                eos_token_id=self.tokenizer.eos_token_id,
                use_cache=True,
            )
        new_tokens = output[0][enc["input_ids"].shape[1]:]
        reason = _clean_reason(self.tokenizer.decode(new_tokens, skip_special_tokens=True))
        if verdict == "phishing" and not _has_structural_risk_facts(url):
            # Base Qwen can hallucinate a plausible story (e.g. "subdomain
            # masking" when subdomains: none). Do not show unsupported text.
            return UNSUPPORTED_REASON
        return reason

    def predict(self, urls: list[str], batch_size: int = 8, explain: bool = False) -> list[dict]:
        from llm.url_classifier.train_qwen_url import build_prompt

        results: list[dict] = []
        phish_id, safe_id = self.label_ids[1], self.label_ids[0]
        for start in range(0, len(urls), batch_size):
            chunk = urls[start : start + batch_size]
            prompts = [build_prompt(self.tokenizer, url, self.max_url_chars) for url in chunk]
            enc = self.tokenizer(
                prompts, return_tensors="pt", padding=True, truncation=True,
                max_length=self.max_seq_len, add_special_tokens=False,
            )
            enc = {k: v.to(self.device) for k, v in enc.items()}
            with self.torch.no_grad():
                logits = self.model(**enc).logits
            last = enc["attention_mask"].sum(dim=1) - 1
            for i, url in enumerate(chunk):
                row = logits[i, int(last[i]), :]
                p_phish = self.torch.softmax(row[[phish_id, safe_id]].float(), dim=-1)[0].item()
                label = 1 if p_phish >= 0.5 else 0
                item = {
                    "url": url,
                    "label": label,
                    "verdict": LABEL_NAMES[label],
                    "prob_phishing": round(p_phish, 6),
                }
                if explain:
                    try:
                        item["reason"] = self.explain(url, LABEL_NAMES[label], p_phish)
                    except Exception:  # noqa: BLE001 - explanation must not break classification
                        item["reason"] = ""
                results.append(item)
        return results
