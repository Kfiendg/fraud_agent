"""Centralized runtime configuration for the Day 1 scaffold."""

from __future__ import annotations

import os

from dotenv import load_dotenv


load_dotenv()

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5-20250929")

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small")

HITL_MODE = os.getenv("HITL_MODE", "true").lower() == "true"
MAX_ITERATIONS = int(os.getenv("MAX_ITERATIONS", "3"))

LANGSMITH_TRACING = os.getenv("LANGSMITH_TRACING", "false").lower() == "true"
LANGSMITH_API_KEY = os.getenv("LANGSMITH_API_KEY")


def validate() -> bool:
    """Validate environment variables needed by later runtime steps."""
    missing: list[str] = []
    if not ANTHROPIC_API_KEY:
        missing.append("ANTHROPIC_API_KEY")
    if not OPENAI_API_KEY:
        missing.append("OPENAI_API_KEY")
    if missing:
        raise RuntimeError(f"missing {', '.join(missing)}")
    return True


if __name__ == "__main__":
    validate()
    print(f"config loaded: model={ANTHROPIC_MODEL}, hitl={HITL_MODE}")
