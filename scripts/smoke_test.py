"""Day 1 smoke test for configuration, package imports, and provider access."""

from __future__ import annotations

import sys
import tempfile

from src.config import ANTHROPIC_MODEL, HITL_MODE, validate


def smoke() -> None:
    print(f"config defaults: model={ANTHROPIC_MODEL}, hitl={HITL_MODE}")

    from fastapi import FastAPI
    import chromadb
    from langchain_anthropic import ChatAnthropic
    from langchain_core.tools import tool
    from langgraph.graph import StateGraph
    from langgraph.prebuilt import ToolNode

    _ = FastAPI
    _ = StateGraph
    _ = ToolNode

    try:
        validate()
    except RuntimeError as exc:
        print(f"Expected configuration failure: {exc}.", file=sys.stderr)
        raise SystemExit(1) from exc

    llm = ChatAnthropic(model=ANTHROPIC_MODEL)
    response = llm.invoke("say ok in one word")
    content = response.content if isinstance(response.content, str) else str(response.content)
    if "ok" not in content.lower():
        raise RuntimeError(f"Anthropic trivial call returned unexpected content: {content!r}")

    @tool
    def dummy(x: str) -> str:
        """Echo tool used to verify bind_tools wiring."""
        return x

    llm.bind_tools([dummy]).invoke("call the dummy tool with hi")

    with tempfile.TemporaryDirectory() as temp_dir:
        client = chromadb.PersistentClient(path=temp_dir)
        collection = client.get_or_create_collection("test")
        collection.upsert(documents=["smoke_test_doc"], ids=["smoke-1"])
        stored = collection.get(ids=["smoke-1"])
        if stored["ids"] != ["smoke-1"]:
            raise RuntimeError(f"Unexpected Chroma upsert result: {stored!r}")

    print("smoke test passed")


if __name__ == "__main__":
    smoke()
