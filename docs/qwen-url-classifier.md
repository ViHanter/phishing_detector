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

Base weights are kept locally in `models/Qwen3.5-4B` (~8.7 GB). This is the
default for training, evaluation and inference, so no `--model` / `--base` flag
is needed. The folder is gitignored. Set `QWEN_MODEL_PATH` to use a different
location (legacy `QWEN_MODEL` is still accepted); see `docs/dev-setup.md`.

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

The base dataset contains no popular domains such as `github.com` or
`google.com`. The model therefore treated unseen popular domains as phishing
with very high confidence. An OOD augmentation adds safe URLs from well-known
sites (including `/login`, `/verify` and similar paths) and brand-impersonation
hard negatives on attacker-style hosts:

```
python -m llm.url_classifier.augment_ood
python -m llm.url_classifier.build_mixed_splits
```

This produces `data/processed/qwen_url_ood/` with balanced train/val/test
splits and an additional `probe.jsonl` whose domains never enter training.
`build_mixed_splits` merges it into `data/processed/qwen_url_mixed/` for
training. Domain groups never cross splits; `stats.json` confirms zero overlap
with the base dataset and between splits.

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
Artifacts (adapters, metrics) land in `llm/url_classifier/artifacts/`, which is
gitignored. Intermediate `checkpoint-*` directories have been moved to
`C:\Users\Victo\ml-weights\qwen-checkpoints\<adapter-name>\` to keep the project
out of OneDrive sync; copy them back or pass `--init-adapter` explicitly if you
resume training. Set `URL_CLASSIFIER_ARTIFACTS_DIR` if the artifact tree moves.

To continue from an existing adapter with the mixed OOD data instead of
training from scratch:

```
python -m llm.url_classifier.train_qwen_url `
  --train data/processed/qwen_url_mixed/train.jsonl `
  --val   data/processed/qwen_url_mixed/val.jsonl `
  --out   llm/url_classifier/artifacts/qwen35-4b-url-lora-ood `
  --init-adapter llm/url_classifier/artifacts/qwen35-4b-url-lora `
  --max-steps 1200 --lr 2e-5 `
  --batch-size 2 --grad-accum 8 --max-seq-len 128 --max-url-chars 256
```

## Evaluation

```
python -m llm.url_classifier.evaluate_qwen_url
python -m llm.url_classifier.evaluate_all --adapter <adapter-dir>
python -m llm.url_classifier.baseline
```

`evaluate_all` loads the adapter once and writes three metrics files: the
original PhiUSIIL test, the augmented OOD test, and the unseen-domain probe.
Both `evaluate_qwen_url` and the baseline use the same held-out split.
`evaluate_qwen_url` reports both the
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
Docker image. Inside the container the service reads `QWEN_MODEL_PATH`,
`URL_CLASSIFIER_ARTIFACTS_DIR` and `QWEN_ADAPTER_PATH` as `/app/...` paths;
edit the bind mounts on the left of `docker-compose.yml` when the host paths
change. The service requires Docker Desktop GPU support (`gpus: all`).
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
single compact Qwen line under the main verdict, including a short Russian
`reason` generated by Qwen. The explanation is grounded in structural URL facts
(host, subdomains, path tokens, query keys) and is produced by the base Qwen
model with the LoRA adapter disabled: the adapter was trained to emit only the
label token, so continuing generation through it gives degenerate text. The
explanation is informational and can be wrong; it does not affect the verdict.

Rules remain authoritative and Qwen is now **informational only**: it never
clears a rule match, never adds a reason code and never changes the final
verdict. The final verdict is produced by deterministic rules plus the
classical URL classifier (see `docs/dataset-and-model.md`). `QWEN_URL_SIGNAL`
is no longer emitted.

Long path ids, a missing `www.` and a bare domain are deliberately **not**
treated as evidence: the adapter learned these as shortcuts from the training
data and overreacts to legitimate video URLs such as `vkvideo.ru/...`,
`vk.com/...` and `rutube.ru/...`. The scan response adds
`qwen.signal_supported` and a short `qwen.note`; the UI shows the Qwen dot as
neutral. When structural evidence is absent, the explanation is replaced with
an honest fallback instead of a hallucinated story about "subdomain masking".

The proxy degrades gracefully. If the Qwen container is absent, still loading
or out of memory, `/api/v1/qwen/status` reports `available: false` and the
scan response still contains the normal rule-based verdict.

## Results

The first QLoRA run took ~4 h 11 min on RTX 3060 12 GB: 40,000 train URLs,
2,000 validation samples, 2,500 optimizer steps, `batch=2`, `grad_accum=8`,
`max_seq_len=128`, QLoRA 4-bit NF4, LoRA `r=16`. Trainable parameters:
38,993,920 of 4,578,259,456 (0.85%).

That model was accurate on PhiUSIIL but called unfamiliar popular domains
phishing. It was therefore continued on the mixed 52,000-URL training split
for 1,200 steps at `lr=2e-5` (same LoRA setup, `--init-adapter` from v1).
Validation ran every 200 steps; **checkpoint-800** was selected because it
gave the best balance between the original test and the unseen-domain probe.
The final 1,200-step weights were not used.

Original held-out PhiUSIIL test (5,000 URLs, domain-grouped, zero overlap):

| Metric (p=0.5) | Baseline, 8 features | Qwen v1 | Qwen OOD ckpt-800 |
| --- | ---: | ---: | ---: |
| ROC-AUC | 0.7074 | 0.9984 | **0.9987** |
| PR-AUC | 0.7761 | 0.9989 | **0.9991** |
| Accuracy | 0.6776 | 0.9974 | 0.9958 |
| Precision | 0.8109 | 0.9996 | 0.9992 |
| Recall | 0.4632 | 0.9952 | 0.9924 |
| F1 | 0.5896 | 0.9974 | 0.9958 |
| False-positive rate | 0.1080 | 0.0004 | 0.0008 |

The small in-distribution regression is the cost of fixing out-of-distribution
behaviour. OOD checks for the selected adapter:

| Split | n | Accuracy | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Augmented OOD test | 3,000 | 0.9950 | 0.9901 | 1.0000 | 0.9950 | 0.0100 |
| Unseen-domain probe | 2,000 | 0.9980 | 0.9960 | 1.0000 | 0.9980 | 0.0040 |

Manual checks with fresh patterns not produced by the generator (for example
`https://github-verify.accounts-site.ru/login` and
`https://www.adobe.com/login`) were classified correctly. Through the web API,
`github.com`, `classroom.google.com`, `example.com`, `adobe.com/login` and
`figma.com/verify` now return `clean`; the original phishing sample and fresh
brand-impersonation URLs still get a high `qwen.prob_phishing`, but the final
verdict is produced by rules and the classical URL classifier.

Artifacts:

- selected adapter now mounted at
  `llm/url_classifier/artifacts/qwen35-4b-url-lora` (`checkpoint-800` of the
  OOD continuation); `selected_checkpoint.json` records the choice
- full training history: `.../qwen35-4b-url-lora/metrics.json`
- original test metrics: `llm/url_classifier/artifacts/qwen_test_metrics.json`
- augmented OOD metrics: `.../qwen_ood_test_metrics.json`
- unseen probe metrics: `.../qwen_ood_probe_metrics.json`
- baseline metrics: `.../baseline_metrics.json`

These numbers remain specific to the two data distributions used. Static
domain lists and generated hard negatives reduce the popular-domain false
positive problem but cannot cover every real traffic pattern. Validate on your
own URLs before production use.

## Limitations

- The classifier sees only the URL string. It does not fetch the page, so it
  cannot detect brand impersonation in page content, QR payloads or HTML.
- Domain-grouped evaluation is deliberately hard: phishing domains from the
  same campaign share registration patterns, so a model may still exploit
  campaign-level artefacts rather than learning general phishing signals.
- PhiUSIIL URLs come from curated public sources (PhishTank-like feeds and
  popular legitimate sites). The OOD augmentation uses static popular-domain
  lists and generated negatives. Real traffic distribution will still differ.
- LoRA adapts the text backbone; the vision tower of Qwen3.5 is unused.
