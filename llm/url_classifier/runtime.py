"""Load a Qwen3.5-4B URL classifier (base + optional LoRA adapter) and predict."""
from __future__ import annotations

from pathlib import Path

from llm.url_classifier.train_qwen_url import DEFAULT_MODEL

LABEL_NAMES = {0: "safe", 1: "phishing"}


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

    def predict(self, urls: list[str], batch_size: int = 8) -> list[dict]:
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
                results.append(
                    {
                        "url": url,
                        "label": label,
                        "verdict": LABEL_NAMES[label],
                        "prob_phishing": round(p_phish, 6),
                    }
                )
        return results
