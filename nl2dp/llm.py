"""LLM API wrapper + token counting. Owner: Member 2.

Provider and model come from config.yaml; the API key from .env (LLM_API_KEY).
Every call must report token usage so results.csv can record tokens_in/out.
"""

from dataclasses import dataclass


@dataclass
class LLMResponse:
    text: str
    tokens_in: int
    tokens_out: int


def complete(system: str, user: str) -> LLMResponse:
    """Send one prompt and return the text plus token usage."""
    raise NotImplementedError
