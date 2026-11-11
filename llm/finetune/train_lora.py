import argparse
import json
import sys
from pathlib import Path

DEFAULT_MODEL = "Qwen/Qwen2.5-3B-Instruct"


def main() -> None:
    parser = argparse.ArgumentParser(description="LoRA дообучение пояснителя вердиктов")
    parser.add_argument("--data", type=str, default=str(Path(__file__).parent / "datasets" / "explain.jsonl"))
    parser.add_argument("--base", type=str, default=DEFAULT_MODEL)
    parser.add_argument("--out", type=str, default=str(Path(__file__).parent / "out_lora"))
    parser.add_argument("--epochs", type=float, default=3.0)
    args = parser.parse_args()

    try:
        import torch
        from peft import LoraConfig
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            TrainingArguments,
        )
        from trl import SFTConfig, SFTTrainer
    except ImportError as e:
        print(f"не хватает: {e}", file=sys.stderr)
        print(
            "pip install 'torch' transformers peft trl accelerate bitsandbytes",
            file=sys.stderr,
        )
        sys.exit(1)

    data_path = Path(args.data)
    if not data_path.exists():
        print(f"нет датасета: {data_path}; сначала: python -m llm.finetune.export_dataset explain", file=sys.stderr)
        sys.exit(1)

    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"device: {device}, модель: {args.base}")

    tokenizer = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForCausalLM.from_pretrained(
        args.base,
        torch_dtype="auto",
        device_map="auto" if device == "cuda" else None,
    )

    lora = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
        task_type="CAUSAL_LM",
    )

    def training_data(dataset_path: Path):
        with open(dataset_path, encoding="utf-8") as fh:
            for line in fh:
                sample = json.loads(line)
                text = tokenizer.apply_chat_template(
                    sample["messages"], tokenize=False, add_generation_prompt=False
                )
                yield {"text": text}

    trainer = SFTTrainer(
        model=model,
        train_dataset=list(training_data(data_path)),
        peft_config=lora,
        args=SFTConfig(
            output_dir=args.out,
            num_train_epochs=args.epochs,
            per_device_train_batch_size=2,
            gradient_accumulation_steps=4,
            learning_rate=2e-4,
            logging_steps=5,
            save_strategy="epoch",
            report_to=[],
        ),
    )
    trainer.train()
    trainer.save_model(args.out)
    print(f"[+] адаптер сохранён: {args.out}")


if __name__ == "__main__":
    main()
