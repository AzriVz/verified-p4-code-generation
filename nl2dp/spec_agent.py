"""Spec Agent: intent text -> ACL spec JSON. Owner: Member 2.

- Prompt: prompts/spec.txt
- Validate with nl2dp.contracts.validate_spec; re-ask up to
  config orchestrator.spec_max_retries times on invalid output.
- Optional operator y/n confirmation (config orchestrator.confirm_spec).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .config import ROOT, load_config
from .contracts import ContractError, validate_spec
from .llm import complete


class SpecGenerationError(ValueError):
    """The model did not produce a valid ACL spec within the retry limit."""


class SpecConfirmationError(ValueError):
    """The operator rejected the generated ACL spec."""


def _parse_spec(text: str) -> dict:
    content = text.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", content, re.DOTALL | re.IGNORECASE)
    if fenced:
        content = fenced.group(1).strip()
    parsed = json.loads(content)
    if not isinstance(parsed, dict):
        raise ValueError("the JSON response must be an object")
    return validate_spec(parsed)


def _write_attempt(
    log_dir: Path | None,
    attempt: int,
    prompt: str,
    response_text: str,
    tokens_in: int,
    tokens_out: int,
    error: str | None,
) -> None:
    if log_dir is None:
        return
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / f"attempt_{attempt:02d}.json"
    path.write_text(
        json.dumps(
            {
                "prompt": prompt,
                "response": response_text,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "validation_error": error,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )


def generate_spec(
    intent: str, log_dir: str | Path | None = None
) -> tuple[dict, int, int]:
    """Return (spec, tokens_in, tokens_out)."""
    if not intent.strip():
        raise ValueError("intent must not be empty.")

    cfg = load_config()
    retries = int(cfg.get("orchestrator", {}).get("spec_max_retries", 2))
    if retries < 0:
        raise ValueError("orchestrator.spec_max_retries cannot be negative.")

    prompt_template = (ROOT / "prompts" / "spec.txt").read_text(encoding="utf-8")
    base_prompt = prompt_template.replace("{intent}", intent)
    retry_note = ""
    tokens_in = 0
    tokens_out = 0
    log_path = Path(log_dir) if log_dir is not None else None
    last_error = ""

    for attempt in range(1, retries + 2):
        prompt = base_prompt + retry_note
        response = complete(
            "You convert network ACL requests into exact JSON. Follow the user "
            "instructions and return only the requested JSON object.",
            prompt,
        )
        tokens_in += response.tokens_in
        tokens_out += response.tokens_out
        try:
            spec = _parse_spec(response.text)
        except (json.JSONDecodeError, ContractError, ValueError) as exc:
            last_error = str(exc)
            _write_attempt(
                log_path, attempt, prompt, response.text,
                response.tokens_in, response.tokens_out, last_error,
            )
            retry_note = (
                "\n\nYour previous response was invalid. Correct this issue and "
                "return only one valid JSON object:\n"
                f"{last_error}\nPrevious response:\n{response.text}"
            )
            continue

        _write_attempt(
            log_path, attempt, prompt, response.text,
            response.tokens_in, response.tokens_out, None,
        )
        if cfg.get("orchestrator", {}).get("confirm_spec", False):
            print(json.dumps(spec, indent=2))
            while True:
                answer = input("Accept this ACL spec? [y/n]: ").strip().lower()
                if answer in {"y", "yes"}:
                    break
                if answer in {"n", "no"}:
                    raise SpecConfirmationError("The operator rejected the ACL spec.")
                print("Please answer y or n.")
        return spec, tokens_in, tokens_out

    raise SpecGenerationError(
        f"Could not generate a valid ACL spec after {retries + 1} attempts: {last_error}"
    )
