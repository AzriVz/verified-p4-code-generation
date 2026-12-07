"""Spec Agent: intent text -> ACL spec JSON. Owner: Member 2.

- Prompt: prompts/spec.txt
- Validate with nl2dp.contracts.validate_spec; re-ask up to
  config orchestrator.spec_max_retries times on invalid output.
- Optional operator y/n confirmation (config orchestrator.confirm_spec).
"""


def generate_spec(intent: str) -> tuple[dict, int, int]:
    """Return (spec, tokens_in, tokens_out)."""
    raise NotImplementedError
