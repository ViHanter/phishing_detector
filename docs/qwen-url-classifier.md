# Qwen3.5-4B URL classifier (experiment)

This is a separate experiment. It does **not** replace the rule engine or the
8-feature logistic-regression model used by the API. The trained LoRA adapter
is a URL-only text classifier: it receives a URL string and answers either
`phishing` or `safe`.

## Hardware / environment

Measured on: RTX 3060 12 GB, 17 GB RAM, Windows. In this environment the
usable QLoRA configuration is `batch-size=2`, `max-seq-len=128`,
`grad-accum=8`. Larger batches or `max-seq-len=256` spill into shared memory
and become several times slower.

Training dependencies are intentionally kept out of `requirements.txt`:

```
python -m venv <venv-outside-onedrive>
pip install torch==2.14.1 --index-url https://download.pytorch.org/whl/cu130
pip install -r requirements-training.txt
```

`transformers >= 4.57` is required: older versions have no `qwen3_5` module.
`Qwen/Qwen3.5-4B` is a multimodal model (`Qwen3_5ForConditionalGeneration`),
so it is loaded through `AutoModelForImageTextToText`, not through the old
`AutoModelForCausalLM` script in `llm/finetune/train_lora.py`.

Base weights are already included locally in `models/Qwen3.5-4B` (~9.3 GB).
This path is the default for training, evaluation and inference, so no
`--model` / `--base` flag is needed. The folder is gitignored.

To re-download the weights:

```
huggingface-cli download Qwen/Qwen3.5-4B --local-dir models/Qwen3.5-4B
```

On Windows, if the HF client stalls on large shards, direct `curl.exe -L -C -`
downloads from `https://huggingface.co/Qwen/Qwen3.5-4B/resolve/main/<file>`
work and can be resumed.

## Data

Source: PhiUSIIL Phishing URL Dataset, UCI repository ID 967, CC BY 4.0.
The raw CSV is placed at `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`.
The UCI label convention is inverted (`0=phishing`, `1=legitimate`), so the
project convention (`0=legitimate`, `1=phishing`) is applied during prep.

```
python -m llm.url_classifier.prepare_data
```

After de-duplication 235,370 URLs remain. Splits are 70/15/15 grouped by
**registrable domain**: a domain never appears in two splits, so the model
cannot memorise hosts. The default configuration samples a balanced
40,000 train / 5,000 validation / 5,000 test set. `stats.json` in the output
directory records exact counts and confirms zero domain overlap.

## Training

QLoRA: 4-bit NF4 base weights, bf16 compute, LoRA `r=16, alpha=32` on all
linear layers, gradient checkpointing, completion-only loss. The prompt uses
`enable_thinking=False` so the answer comes directly after
`<|im_start|>assistant\n<think>\n\n</think>\n\n`. The loss is computed only on
the answer tokens (`safe` / `phishing`) and EOS.

```
python -m llm.url_classifier.train_qwen_url `
  --train data/processed/qwen_url/train.jsonl `
  --val   data/processed/qwen_url/val.jsonl `
  --out   llm/url_classifier/artifacts/qwen35-4b-url-lora `
  --batch-size 2 --grad-accum 8 --max-seq-len 128 --max-url-chars 256
```

`--max-steps 20 --eval-steps 0 --save-steps 0` gives a quick smoke run.
On Windows, setting `USE_HUB_KERNELS=NO` avoids an unnecessary Triton JIT path;
training works without it too, but the first step is slower.
Artifacts (adapters, checkpoints, metrics) land in
`llm/url_classifier/artifacts/`, which is gitignored.

## Evaluation

```
python -m llm.url_classifier.evaluate_qwen_url
python -m llm.url_classifier.baseline
```

Both scripts use the same held-out split. `evaluate_qwen_url` reports both the
argmax decision at `p=0.5` and a decision at a threshold selected on the
validation split for a 1% false-positive target. The baseline reports the
same two operating points.

## Inference

```
python -m llm.url_classifier.classify <url1> [<url2> ...]
```

Loads the base model in 4-bit plus the LoRA adapter. This is offline/local
inference. The same runtime is also exposed through a dedicated service for the
web UI (see below); the main API image itself stays small.

## Web integration

`docker compose up --build -d` starts a third service, `qwen-api`, on internal
port `8001`. It is not published to the host. Locally mounted, read-only
binds provide `models/Qwen3.5-4B` and
`llm/url_classifier/artifacts/qwen35-4b-url-lora`; neither is copied into a
Docker image. The service requires Docker Desktop GPU support (`gpus: all`).
For a CPU-only host remove `gpus: all` and set `QWEN_4BIT=0`; the first request
will be much slower.

The model loads lazily on the first classification request. The first request
can therefore take several minutes; subsequent requests reuse the loaded model.
`POST /qwen/warmup` can preload it explicitly.

Endpoints:

- Qwen service: `GET /health`, `POST /classify`, `POST /warmup`.
- Main API proxy: `GET /api/v1/qwen/status`, `POST /api/v1/qwen/classify`.
- Combined scan: `POST /api/v1/scan/url` with
  `{"url":"https://...","include_qwen":true}` adds a `qwen` field to the
  response.

In the Streamlit sidebar the checkbox **Qwen-оценка URL** is enabled only when
`GET /api/v1/qwen/status` reports `available: true`. The result page shows a
single compact Qwen line under the main verdict. Rules remain authoritative:
Qwen never clears a rule match and never independently changes the final
verdict to `phishing`. When the rules say `clean` and Qwen says `phishing`, the
final verdict becomes `suspicious` with reason `QWEN_URL_SIGNAL`.

The proxy degrades gracefully. If the Qwen container is absent, still loading
or out of memory, `/api/v1/qwen/status` reports `available: false` and the
scan response still contains the normal rule-based verdict.

## Results

Training ran 2026-11-27 09:19–13:30 (~4 h 11 min) on RTX 3060 12 GB:
40,000 train URLs, 2,000 validation samples, 2,500 optimizer steps,
`batch=2`, `grad_accum=8`, `max_seq_len=128`, QLoRA 4-bit NF4, LoRA `r=16`.
Trainable parameters: 38,993,920 of 4,578,259,456 (0.85%).

Held-out test: 5,000 URLs, registrable-domain-grouped split, zero domain
overlap with train/val.

| Metric (decision at p=0.5) | Baseline, 8 features | Qwen3.5-4B LoRA |
| --- | ---: | ---: |
| ROC-AUC | 0.7074 | **0.9984** |
| PR-AUC | 0.7761 | **0.9989** |
| Accuracy | 0.6776 | **0.9974** |
| Precision | 0.8109 | **0.9996** |
| Recall | 0.4632 | **0.9952** |
| F1 | 0.5896 | **0.9974** |
| False-positive rate | 0.1080 | **0.0004** |

At the threshold selected on validation for a 1% FPR target (baseline
`0.6756`, Qwen `0.0203`):

| Metric | Baseline | Qwen3.5-4B LoRA |
| --- | ---: | ---: |
| Accuracy | 0.6810 | **0.9936** |
| Precision | 0.9860 | **0.9916** |
| Recall | 0.3672 | **0.9956** |
| F1 | 0.5351 | **0.9936** |
| False-positive rate | 0.0052 | 0.0084 |

Artifacts:

- final adapter: `llm/url_classifier/artifacts/qwen35-4b-url-lora`
  (`adapter_model.safetensors`, 148.8 MB)
- training history and final validation: `.../qwen35-4b-url-lora/metrics.json`
- held-out test metrics: `llm/url_classifier/artifacts/qwen_test_metrics.json`
- baseline metrics: `llm/url_classifier/artifacts/baseline_metrics.json`

These numbers are specific to PhiUSIIL. The model learns strong lexical
patterns present in this dataset; domain grouping prevents host memorisation
but not campaign-level URL artefacts. Validate on your own traffic before
using it in production.

## Limitations

- The classifier sees only the URL string. It does not fetch the page, so it
  cannot detect brand impersonation in page content, QR payloads or HTML.
- Domain-grouped evaluation is deliberately hard: phishing domains from the
  same campaign share registration patterns, so a model may still exploit
  campaign-level artefacts rather than learning general phishing signals.
- PhiUSIIL URLs come from curated public sources (PhishTank-like feeds and
  popular legitimate sites). Real traffic distribution will differ.
- LoRA adapts the text backbone; the vision tower of Qwen3.5 is unused.
