"""OpenAI-compatible LLM client + token counting. Owner: Member 2."""

from dataclasses import dataclass
import os

from dotenv import load_dotenv

from .config import ROOT, load_config

load_dotenv(ROOT / ".env")


@dataclass
class LLMResponse:
    text: str
    tokens_in: int
    tokens_out: int


def _new_client():
    """Create an OpenAI SDK client for OpenAI or an Ollama-compatible endpoint."""
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError(
            "The OpenAI Python SDK is required; install the project requirements."
        ) from exc

    cfg = load_config().get("llm", {})
    provider = str(cfg.get("provider", "")).strip().lower()
    base_url = os.getenv("LLM_BASE_URL") or cfg.get("base_url") or None
    api_key = os.getenv("LLM_API_KEY")

    if provider == "ollama":
        base_url = base_url or "http://localhost:11434/v1"
        api_key = api_key or "ollama"
    elif provider == "openai":
        if not api_key:
            raise RuntimeError(
                "LLM_API_KEY is required when llm.provider is 'openai'."
            )
    else:
        raise ValueError(
            f"Unsupported LLM provider {provider!r}; use 'ollama' or 'openai'."
        )

    # Ollama only accepts requests whose Host header is localhost when it
    # listens on localhost; behind `tailscale serve` the Host is the .ts.net
    # name and Ollama answers 403. LLM_HOST_HEADER=localhost:11434 fixes that.
    host_header = os.getenv("LLM_HOST_HEADER") or cfg.get("host_header") or None
    if host_header:
        return OpenAI(api_key=api_key, base_url=base_url,
                      default_headers={"Host": host_header})
    return OpenAI(api_key=api_key, base_url=base_url)


def complete(system: str, user: str) -> LLMResponse:
    """Send one prompt and return the text plus token usage."""
    cfg = load_config().get("llm", {})
    model = str(cfg.get("model", "")).strip()
    if not model:
        raise ValueError("Set llm.model in config.yaml before making an LLM call.")

    max_output_tokens = int(cfg.get("max_output_tokens", 4096))
    if max_output_tokens < 1:
        raise ValueError("llm.max_output_tokens must be greater than zero.")

    response = _new_client().chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        temperature=float(cfg.get("temperature", 0.2)),
        max_tokens=max_output_tokens,
    )
    if not response.choices:
        raise RuntimeError("The LLM returned no completion choices.")

    text = response.choices[0].message.content
    if not isinstance(text, str):
        raise RuntimeError("The LLM returned no text content.")

    usage = response.usage
    if usage is None or usage.prompt_tokens is None or usage.completion_tokens is None:
        raise RuntimeError(
            "The LLM response omitted token usage; token metrics cannot be recorded."
        )

    return LLMResponse(text, int(usage.prompt_tokens), int(usage.completion_tokens))
