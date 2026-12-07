# Dataset

One JSON file per intent in `intents/`, format in `nl2dp/schemas/intent.schema.json`.
Written **by hand**, never from LLM output. Each file is reviewed by
another member (check that every `expect` is correct).

- IDs: `D01`–`D05` dasar, `M01`–`M05` menengah, `L01`–`L05` lanjut.
- 4–8 tests each: packets that match a rule, packets that don't, and edge
  cases (prefix boundaries, same port with a different protocol, ICMP).
- `dst` must be a real host IP from `testbed/README.md`.
- ICMP tests use `"dport": null`.

`example_intent.json` shows the format; it lives outside `intents/` so experiments
don't pick it up.

Validate before committing:

```bash
python -m nl2dp.contracts dataset/intents/*.json
```
