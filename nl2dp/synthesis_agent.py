"""Synthesis Agent: spec -> P4 program + table entries. Owner: Member 2.

- Prompt: prompts/synthesis.txt with spec, templates/base_acl.p4 and the
  mandatory rules (P4-16, v1model, Ethernet/IPv4/TCP/UDP parser, one ACL table
  with ternary/lpm match + priority).
- Repair mode: prompts/repair.txt + previous program + compiler error OR
  counterexample.
- Ask the LLM to wrap outputs in clear tags (<p4>...</p4>, <entries>...</entries>).
"""

from dataclasses import dataclass
import json
import re
from pathlib import Path

from .config import ROOT
from .contracts import ContractError, validate_entries
from .llm import complete


class SynthesisOutputError(ValueError):
    """The model response did not contain a valid P4 program and entries."""


@dataclass
class Candidate:
    program: str          # P4 source
    entries: list[dict]   # table entries, JSON
    tokens_in: int
    tokens_out: int


def synthesize(spec: dict, previous: Candidate | None = None,
               feedback: str | dict | None = None,
               log_dir: str | Path | None = None) -> Candidate:
    """First attempt when previous is None, otherwise a repair attempt."""
    spec_text = json.dumps(spec, indent=2, ensure_ascii=False)
    if previous is None:
        prompt = (ROOT / "prompts" / "synthesis.txt").read_text(encoding="utf-8")
        prompt = prompt.replace("{spec}", spec_text)
        prompt = prompt.replace(
            "{template}",
            (ROOT / "templates" / "base_acl.p4").read_text(encoding="utf-8"),
        )
    else:
        if feedback is None:
            raise ValueError("feedback is required when repairing a prior candidate.")
        prompt = (ROOT / "prompts" / "repair.txt").read_text(encoding="utf-8")
        prompt = prompt.replace("{spec}", spec_text)
        prompt = prompt.replace("{program}", previous.program)
        prompt = prompt.replace(
            "{entries}", json.dumps(previous.entries, indent=2, ensure_ascii=False)
        )
        feedback_text = (
            json.dumps(feedback, indent=2, ensure_ascii=False)
            if isinstance(feedback, dict)
            else str(feedback)
        )
        prompt = prompt.replace("{feedback}", feedback_text)

    response = complete(
        "You generate and repair P4-16 programs for the BMv2 v1model target. "
        "Follow the output format exactly and do not add prose outside the tags.",
        prompt,
    )
    try:
        program, entries = _parse_candidate(response.text, spec)
    except (ValueError, json.JSONDecodeError, ContractError) as exc:
        _write_attempt(
            Path(log_dir) if log_dir is not None else None,
            prompt,
            response.text,
            response.tokens_in,
            response.tokens_out,
            str(exc),
        )
        raise SynthesisOutputError(str(exc)) from exc

    _write_attempt(
        Path(log_dir) if log_dir is not None else None,
        prompt,
        response.text,
        response.tokens_in,
        response.tokens_out,
        None,
    )
    return Candidate(program, entries, response.tokens_in, response.tokens_out)


def _parse_candidate(text: str, spec: dict | None = None) -> tuple[str, list[dict]]:
    p4_blocks = re.findall(r"<p4>\s*(.*?)\s*</p4>", text, flags=re.DOTALL | re.IGNORECASE)
    entries_blocks = re.findall(
        r"<entries>\s*(.*?)\s*</entries>", text, flags=re.DOTALL | re.IGNORECASE
    )
    if len(p4_blocks) != 1 or len(entries_blocks) != 1:
        raise ValueError("response must contain exactly one <p4> and one <entries> block")

    program = _strip_fence(p4_blocks[0], ("p4",))
    if not program.strip():
        raise ValueError("<p4> block is empty")
    entries_text = _strip_fence(entries_blocks[0], ("json",))
    entries = json.loads(entries_text)
    if not isinstance(entries, list):
        raise ValueError("<entries> must contain a JSON list")
    entries = _normalize_numeric_strings(entries)
    if spec is not None:
        _remove_unconstrained_matches(entries, spec)
    validate_entries(entries)
    return program.strip() + "\n", entries


def _normalize_numeric_strings(value):
    """Convert decimal strings in entry values to integers for the JSON contract."""
    if isinstance(value, str) and re.fullmatch(r"\d+", value):
        return int(value)
    if isinstance(value, list):
        return [_normalize_numeric_strings(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_numeric_strings(item) for key, item in value.items()}
    return value


def _remove_unconstrained_matches(entries: list[dict], spec: dict) -> None:
    """Remove model-added keys for dimensions the corresponding rule leaves open."""
    for rule in spec.get("rules", []):
        action = "MyIngress.drop" if rule["action"] == "deny" else "MyIngress.allow"
        priority = rule["priority"] + 1
        matching = [
            entry for entry in entries
            if entry.get("table") == "MyIngress.acl"
            and entry.get("priority") == priority
            and entry.get("action_name") == action
            and not entry.get("default_action", False)
        ]
        for entry in matching:
            match = entry.get("match")
            if not isinstance(match, dict):
                continue
            if rule["protocol"] == "any":
                match.pop("hdr.ipv4.protocol", None)
            if rule["dst_port"] is None:
                match.pop("meta.l4_dport", None)


def _strip_fence(text: str, languages: tuple[str, ...]) -> str:
    language_pattern = "|".join(re.escape(language) for language in languages)
    match = re.fullmatch(
        rf"\s*```(?:{language_pattern})?\s*(.*?)\s*```\s*",
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    return match.group(1) if match else text.strip()


def _write_attempt(
    log_dir: Path | None,
    prompt: str,
    response_text: str,
    tokens_in: int,
    tokens_out: int,
    error: str | None,
) -> None:
    if log_dir is None:
        return
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "synthesis.json").write_text(
        json.dumps(
            {
                "prompt": prompt,
                "response": response_text,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "parse_error": error,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
