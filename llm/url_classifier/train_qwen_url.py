"""QLoRA fine-tune Qwen3.5-4B as a binary URL classifier.

Task: given a URL string, answer exactly one word - ``phishing`` or ``safe``.
The model is trained with completion-only loss: only the answer tokens
contribute to the loss, the prompt is masked with -100.

Usage (from the project root, with the training venv):
    python -m llm.url_classifier.train_qwen_url \
        --train data/processed/qwen_url/train.jsonl \
        --val   data/processed/qwen_url/val.jsonl \
        --out   llm/url_classifier/artifacts/qwen35-4b-url-lora
"""
from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path

from core.config import QWEN_MODEL_PATH, URL_CLASSIFIER_ARTIFACTS_DIR

DEFAULT_MODEL = QWEN_MODEL_PATH
DEFAULT_OUT = Path(URL_CLASSIFIER_ARTIFACTS_DIR) / "qwen35-4b-url-lora"

LABEL_TEXT = {0: "safe", 1: "phishing"}
SYSTEM_PROMPT = (
    "You are a URL phishing classifier. Decide whether the URL is a phishing "
    "attempt or a safe website. Reply with exactly one word: phishing or safe."
)


def read_jsonl(path: Path) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            rows.append((str(item["url"]), int(item["label"])))
    if not rows:
        raise SystemExit(f"empty dataset: {path}")
    return rows


def build_prompt(tokenizer, url: str, max_url_chars: int) -> str:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": url[:max_url_chars]},
    ]
    try:
        return tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
        )
    except TypeError:
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)


def encode_example(tokenizer, url: str, label: int, max_url_chars: int, max_seq_len: int, eos_id: int):
    answer_ids = tokenizer(LABEL_TEXT[label], add_special_tokens=False)["input_ids"] + [eos_id]
    budget = max_seq_len - len(answer_ids)
    if budget < 8:
        raise ValueError("max_seq_len is too small for the answer")

    # Shrink the URL instead of cutting the assistant prompt tail: the model
    # must still see the generation prompt before the answer tokens.
    chars = max_url_chars
    prompt_ids = tokenizer(build_prompt(tokenizer, url, chars), add_special_tokens=False)["input_ids"]
    while len(prompt_ids) > budget and chars > 32:
        chars = max(32, chars - 32)
        prompt_ids = tokenizer(build_prompt(tokenizer, url, chars), add_special_tokens=False)["input_ids"]
    if len(prompt_ids) > budget:
        prompt_ids = prompt_ids[:budget]

    input_ids = prompt_ids + answer_ids
    labels = [-100] * len(prompt_ids) + answer_ids
    return input_ids, labels


def label_token_ids(tokenizer, max_url_chars: int) -> dict[int, int]:
    """Token id of the first answer token, computed in the real prompt context."""
    ids: dict[int, int] = {}
    for label in (0, 1):
        prompt_ids = tokenizer(
            build_prompt(tokenizer, "http://example.com", max_url_chars), add_special_tokens=False
        )["input_ids"]
        full = tokenizer(
            build_prompt(tokenizer, "http://example.com", max_url_chars) + LABEL_TEXT[label],
            add_special_tokens=False,
        )["input_ids"]
        if len(full) <= len(prompt_ids):
            raise ValueError("could not locate answer token")
        ids[label] = full[len(prompt_ids)]
    if ids[0] == ids[1]:
        raise ValueError("label tokens collapsed to the same id")
    return ids


def collate(rows: list[tuple[list[int], list[int]]], pad_id: int):
    import torch

    maxlen = max(len(ids) for ids, _ in rows)
    input_ids = torch.full((len(rows), maxlen), pad_id, dtype=torch.long)
    attention = torch.zeros((len(rows), maxlen), dtype=torch.long)
    labels = torch.full((len(rows), maxlen), -100, dtype=torch.long)
    for i, (ids, lbl) in enumerate(rows):
        n = len(ids)
        input_ids[i, :n] = torch.tensor(ids, dtype=torch.long)
        attention[i, :n] = 1
        labels[i, :n] = torch.tensor(lbl, dtype=torch.long)
    return {"input_ids": input_ids, "attention_mask": attention, "labels": labels}


def load_auto_model(model_name: str, **kwargs):
    from transformers import AutoModelForCausalLM, AutoModelForImageTextToText

    errors = []
    for cls in (AutoModelForImageTextToText, AutoModelForCausalLM):
        try:
            return cls.from_pretrained(model_name, **kwargs)
        except Exception as exc:  # noqa: BLE001 - try the next loader
            errors.append(f"{cls.__name__}: {type(exc).__name__}: {exc}")
    raise RuntimeError("could not load model:\n" + "\n".join(errors))


def load_model(
    model_name: str,
    use_4bit: bool,
    lora_r: int,
    lora_alpha: int,
    lora_dropout: float,
    init_adapter: Path | None = None,
):
    import torch
    from transformers import AutoTokenizer, BitsAndBytesConfig

    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    kwargs: dict = {"trust_remote_code": True}
    if torch.cuda.is_available():
        kwargs["device_map"] = {"": 0}
    if use_4bit:
        kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
        )
    else:
        kwargs["torch_dtype"] = torch.bfloat16

    model = load_auto_model(model_name, **kwargs)
    model.config.use_cache = False
    if hasattr(model, "gradient_checkpointing_enable"):
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})

    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training

    if use_4bit:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    if init_adapter is not None and Path(init_adapter).is_dir():
        print(f"continuing from adapter: {init_adapter}", flush=True)
        model = PeftModel.from_pretrained(model, str(init_adapter), is_trainable=True)
    else:
        lora = LoraConfig(
            r=lora_r,
            lora_alpha=lora_alpha,
            lora_dropout=lora_dropout,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules="all-linear",
        )
        try:
            model = get_peft_model(model, lora)
        except Exception:
            lora.task_type = None
            model = get_peft_model(model, lora)
    model.print_trainable_parameters()
    return model, tokenizer


def make_batches(indices: list[int], batch_size: int, rng: random.Random):
    order = indices[:]
    rng.shuffle(order)
    for start in range(0, len(order), batch_size):
        yield order[start : start + batch_size]


def evaluate(model, tokenizer, examples, token_ids, max_url_chars, max_seq_len, batch_size, pad_id):
    import torch

    model.eval()
    safe_id, phish_id = token_ids[0], token_ids[1]
    correct = 0
    tp = fp = tn = fn = 0
    total = 0
    with torch.no_grad():
        for start in range(0, len(examples), batch_size):
            chunk = examples[start : start + batch_size]
            encoded = [
                encode_example(tokenizer, url, label, max_url_chars, max_seq_len, tokenizer.eos_token_id)
                for url, label in chunk
            ]
            batch = collate(encoded, pad_id)
            batch = {k: v.to("cuda") for k, v in batch.items()}
            logits = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).logits
            for i, ((_, label_ids), (_, gold)) in enumerate(zip(encoded, chunk)):
                # logits at position p predict token p+1; compare the two label
                # logits at the position immediately before the first answer token.
                first_answer = next(j for j, token in enumerate(label_ids) if token != -100)
                pos = first_answer - 1
                pred = 1 if logits[i, pos, phish_id] > logits[i, pos, safe_id] else 0
                total += 1
                if pred == 1 and gold == 1:
                    tp += 1
                elif pred == 1 and gold == 0:
                    fp += 1
                elif pred == 0 and gold == 0:
                    tn += 1
                else:
                    fn += 1
                correct += int(pred == gold)
    model.train()
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "accuracy": correct / total if total else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": total,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--train", type=Path, default=Path("data/processed/qwen_url/train.jsonl"))
    parser.add_argument("--val", type=Path, default=Path("data/processed/qwen_url/val.jsonl"))
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--epochs", type=float, default=1.0)
    parser.add_argument("--batch-size", type=int, default=2)
    parser.add_argument("--grad-accum", type=int, default=8)
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--warmup-ratio", type=float, default=0.03)
    parser.add_argument("--weight-decay", type=float, default=0.0)
    parser.add_argument("--max-seq-len", type=int, default=128)
    parser.add_argument("--max-url-chars", type=int, default=256)
    parser.add_argument("--max-train-samples", type=int, default=0, help="0 = all")
    parser.add_argument("--max-val-samples", type=int, default=2000, help="0 = all")
    parser.add_argument("--max-steps", type=int, default=0, help="0 = full epochs (smoke tests use a small value)")
    parser.add_argument("--eval-steps", type=int, default=200)
    parser.add_argument("--save-steps", type=int, default=500)
    parser.add_argument("--log-steps", type=int, default=10)
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--lora-alpha", type=int, default=32)
    parser.add_argument("--lora-dropout", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-4bit", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument(
        "--init-adapter",
        type=Path,
        default=None,
        help="Continue training from an existing LoRA adapter instead of a fresh one",
    )
    args = parser.parse_args()

    import torch

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)

    device = "cuda" if torch.cuda.is_available() else "cpu"
    if device != "cuda":
        raise SystemExit("CUDA is required for Qwen3.5-4B training")

    train_rows = read_jsonl(args.train)
    val_rows = read_jsonl(args.val)
    if args.max_train_samples > 0 and args.max_train_samples < len(train_rows):
        train_rows = random.Random(args.seed).sample(train_rows, args.max_train_samples)
    if args.max_val_samples > 0 and args.max_val_samples < len(val_rows):
        val_rows = random.Random(args.seed + 1).sample(val_rows, args.max_val_samples)
    print(f"train={len(train_rows)} val={len(val_rows)} device={device}", flush=True)

    started = time.time()
    model, tokenizer = load_model(
        args.model,
        not args.no_4bit,
        args.lora_r,
        args.lora_alpha,
        args.lora_dropout,
        init_adapter=args.init_adapter,
    )
    token_ids = label_token_ids(tokenizer, args.max_url_chars)
    print(f"label token ids: safe={token_ids[0]} phishing={token_ids[1]}", flush=True)

    encoded_train = [
        encode_example(tokenizer, url, label, args.max_url_chars, args.max_seq_len, tokenizer.eos_token_id)
        for url, label in train_rows
    ]

    lengths = [len(ids) for ids, _ in encoded_train]
    print(
        f"tokenized train: mean={sum(lengths)/len(lengths):.1f} p95={sorted(lengths)[int(0.95*len(lengths))]} max={max(lengths)}",
        flush=True,
    )

    trainable = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=args.lr, weight_decay=args.weight_decay)
    steps_per_epoch = math.ceil(len(encoded_train) / (args.batch_size * args.grad_accum))
    total_steps = args.max_steps if args.max_steps > 0 else max(1, math.ceil(steps_per_epoch * args.epochs))
    warmup_steps = max(1, int(total_steps * args.warmup_ratio))

    def lr_lambda(step: int) -> float:
        if step < warmup_steps:
            return step / warmup_steps
        progress = (step - warmup_steps) / max(1, total_steps - warmup_steps)
        return 0.5 * (1.0 + math.cos(math.pi * min(1.0, progress)))

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_lambda)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "train_config.json").write_text(
        json.dumps({k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    history: list[dict] = []
    metrics_path = args.out / "metrics.json"
    if args.resume and metrics_path.exists():
        history = json.loads(metrics_path.read_text(encoding="utf-8")).get("history", [])
        print(f"resuming history with {len(history)} entries", flush=True)

    rng = random.Random(args.seed)
    pad_id = tokenizer.pad_token_id
    indices = list(range(len(encoded_train)))
    global_step = 0
    micro_step = 0
    running_loss = 0.0
    running_count = 0
    t0 = time.time()

    model.train()
    optimizer.zero_grad(set_to_none=True)
    stop = False
    for epoch in range(math.ceil(args.epochs)):
        for batch_idx in make_batches(indices, args.batch_size, rng):
            rows = [encoded_train[i] for i in batch_idx]
            batch = collate(rows, pad_id)
            batch = {k: v.to(device) for k, v in batch.items()}
            with torch.autocast("cuda", dtype=torch.bfloat16):
                loss = model(**batch).loss
            (loss / args.grad_accum).backward()
            running_loss += float(loss.detach())
            running_count += 1
            micro_step += 1

            if micro_step % args.grad_accum == 0:
                torch.nn.utils.clip_grad_norm_(trainable, 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
                global_step += 1

                if global_step % args.log_steps == 0:
                    elapsed = time.time() - t0
                    samples = running_count * args.batch_size
                    print(
                        f"step {global_step}/{total_steps} loss={running_loss/running_count:.4f} "
                        f"lr={scheduler.get_last_lr()[0]:.2e} samples/s={samples/elapsed:.2f}",
                        flush=True,
                    )
                    running_loss = 0.0
                    running_count = 0
                    t0 = time.time()

                if args.eval_steps > 0 and global_step % args.eval_steps == 0:
                    metrics = evaluate(
                        model, tokenizer, val_rows, token_ids, args.max_url_chars, args.max_seq_len, 8, pad_id
                    )
                    print(f"[eval] step {global_step}: {json.dumps(metrics)}", flush=True)
                    history.append({"step": global_step, "split": "val", **metrics})

                if args.save_steps > 0 and global_step % args.save_steps == 0:
                    model.save_pretrained(args.out / f"checkpoint-{global_step}")
                    print(f"saved checkpoint-{global_step}", flush=True)

                if global_step >= total_steps:
                    stop = True
                    break
        if stop:
            break
        if micro_step % args.grad_accum != 0:
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            optimizer.step()
            scheduler.step()
            optimizer.zero_grad(set_to_none=True)
            micro_step += args.grad_accum - (micro_step % args.grad_accum)

    final = evaluate(model, tokenizer, val_rows, token_ids, args.max_url_chars, args.max_seq_len, 8, pad_id)
    print(f"[final val] {json.dumps(final)}", flush=True)
    history.append({"step": global_step, "split": "val_final", **final})

    model.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    metrics_path.write_text(
        json.dumps(
            {
                "model": args.model,
                "lora_r": args.lora_r,
                "lora_alpha": args.lora_alpha,
                "label_text": LABEL_TEXT,
                "label_token_ids": token_ids,
                "train_samples": len(train_rows),
                "val_samples": len(val_rows),
                "global_steps": global_step,
                "history": history,
                "final_val": final,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"[+] adapter saved to {args.out}", flush=True)


if __name__ == "__main__":
    main()
