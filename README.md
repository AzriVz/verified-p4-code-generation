# verified-p4-code-generation (NL2DP)

Tugas Besar ET3203 - Kelompok 17. Natural-language ACL intent -> P4 program,
checked by a compile gate and a formal verification gate, deployed to BMv2.

## Layout

| Path | What | Owner |
|---|---|---|
| `nl2dp/contracts.py`, `nl2dp/schemas/` | Data contracts + validators | all |
| `nl2dp/llm.py`, `spec_agent.py`, `synthesis_agent.py`, `compile_gate.py`, `orchestrator.py` | Generation + loop | Member 2 |
| `nl2dp/property_gen.py`, `verify_gate.py` | Properties + verification | Member 1 |
| `nl2dp/deploy.py`, `testbed/`, `experiments/` | Testbed + experiments | Member 3 |
| `prompts/` | Prompt templates | Member 2 |
| `templates/base_acl.p4` | Reference ACL program (few-shot example) | - |
| `dataset/intents/` | Hand-written intents, see `dataset/README.md` | all |
| `config.yaml` | Model, max_iter, mode, paths | - |

## Python setup

Use Python 3.11 (pinned in `.python-version`): some dependencies have no
wheels for very new Python versions.

```bash
uv venv --python 3.11
```

```bash
source .venv/bin/activate && uv pip install -r requirements.txt
```

```bash
cp .env.example .env
```

## P4 tools

p4c and P4Testgen run from the `p4lang/p4c` Docker image when they are not
installed natively (`tools:` in `config.yaml`). Start Docker, then:

```bash
docker pull p4lang/p4c:latest
```

## Tests

Integration tests (real p4c + P4Testgen) are skipped when neither Docker nor
`p4testgen` is available.

```bash
.venv/bin/python -m pytest -q tests
```

## Check the data contracts

```bash
python -m nl2dp.contracts dataset/example_intent.json dataset/intents/*.json
```

## Configure the LLM

The default provider is Ollama with `qwen2.5-coder:14b`. Start Ollama and pull
the configured model:

```powershell
ollama pull qwen2.5-coder:14b
```

For a local Ollama server, copy `.env.example` to `.env` and leave
`LLM_BASE_URL` empty. For a shared server, set `LLM_BASE_URL` to the HTTPS URL
from `tailscale serve status`, ending in `/v1`, for example
`https://my-pc.example.ts.net/v1`. Ollama does not need a real API key;
`LLM_API_KEY=ollama` is the OpenAI SDK placeholder. Keep the same model,
temperature, and output-token limit for K1, K2, and K3.

To use OpenAI instead, set `llm.provider: openai` in `config.yaml` and provide
`LLM_API_KEY` in `.env`.

## Run

One intent, one mode, without the testbed (generation, compile, verification):

```bash
python -m nl2dp.orchestrator --mode K3 --skip-deploy dataset/intents/D05.json
```

The full experiment (every intent x K1/K2/K3 x `experiment.runs_per_intent`)
on the testbed machine. It starts BMv2 and the hosts itself, appends one row
per run to `experiments/results.csv`, and keeps logs in `experiments/logs/`.
See `testbed/README.md` for setup:

```bash
sudo .venv/bin/python -m experiments.run_all
```

Continue after a crash or Ctrl+C (runs already in `results.csv` are skipped):

```bash
sudo .venv/bin/python -m experiments.run_all --resume
```

## Analyse

Tables (`summary.md`) and figures for the report go to `experiments/figures/`.
`experiments/analyze.ipynb` shows the same output interactively:

```bash
python -m experiments.analyze
```

## Spec Agent accuracy

K1/K2/K3 use the dataset `spec_ref`, so Spec Agent mistakes are measured
separately. Z3 checks whether each generated spec decides every packet like
`spec_ref` (rule order and priority numbers don't matter):

```bash
python -m experiments.spec_accuracy --runs 3
```

Rows go to `experiments/spec_accuracy.csv`, with a differing packet when a
spec is wrong.
