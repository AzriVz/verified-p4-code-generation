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

## Run (once components exist)

```bash
python -m nl2dp.orchestrator --mode K3 dataset/intents/D01.json
```
