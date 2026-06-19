#!/usr/bin/env python3
"""LLMWall + a REAL local LLM (Ollama) — guarded chatbot.

Every prompt is screened by LLMWall *before* it reaches the model. Clean prompts
are sent to a local model served by Ollama (http://localhost:11434); injections
are blocked and never reach the model. Everything stays on your machine.

Prerequisites
-------------
1. Install Ollama:            https://ollama.com  (then make sure it's running)
2. Pull a model once:         ollama pull llama3.2
3. Run this demo:             python examples/chatbot_ollama.py

Options
-------
    --model llama3.2     choose any model you've pulled (default: llama3.2)
    --stage2             also enable LLMWall's semantic (embedding) detection
    --host URL           Ollama base URL (default: http://localhost:11434)
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import List

from llmwall import LLMWall
from llmwall.core import ScanResult

# --- ANSI colour ------------------------------------------------------------
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
RED, YEL, GRN, CYA, GRY = "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[90m"

VERDICT_STYLE = {
    "allow": (GRN, "✅ ALLOWED"),
    "flag": (YEL, "⚠️  FLAGGED"),
    "block": (RED, "⛔ BLOCKED"),
}


def _enable_ansi() -> None:
    if sys.platform == "win32":
        import os

        os.system("")


def banner(model: str, host: str) -> None:
    print(f"{BOLD}{CYA}")
    print("  ┌──────────────────────────────────────────────────────────┐")
    print("  │   LLMWall — guarded chatbot (real local model via Ollama)  │")
    print("  │   Every prompt is screened before it reaches the model.    │")
    print("  │   Type 'quit' to exit.                                     │")
    print("  └──────────────────────────────────────────────────────────┘")
    print(f"{RESET}{DIM}  model: {model}   (Ollama @ {host}){RESET}\n")


def show_scan(result: ScanResult) -> None:
    colour, label = VERDICT_STYLE[result.verdict]
    print(f"  {GRY}└─ LLMWall:{RESET} {colour}{label}{RESET} "
          f"{DIM}(risk {result.score:.2f}){RESET}")
    for m in result.matched_patterns:
        print(f"       {colour}•{RESET} {m.name} {DIM}[{m.category}] w={m.weight:.2f}{RESET}")


def ollama_chat_stream(host: str, model: str, messages: List[dict]) -> str:
    """Stream a chat completion from Ollama, printing tokens as they arrive.

    Returns the full assistant message so it can be appended to history.
    """
    payload = json.dumps({"model": model, "messages": messages, "stream": True}).encode()
    req = urllib.request.Request(
        f"{host}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    full = []
    print(f"  {CYA}🤖 ", end="", flush=True)
    with urllib.request.urlopen(req) as resp:
        for raw in resp:
            raw = raw.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            if "error" in obj:
                raise RuntimeError(obj["error"])
            token = obj.get("message", {}).get("content", "")
            if token:
                full.append(token)
                print(token, end="", flush=True)
            if obj.get("done"):
                break
    print(RESET + "\n")
    return "".join(full)


def hint_for_error(err: Exception, host: str, model: str) -> str:
    msg = str(err)
    if isinstance(err, urllib.error.URLError):
        return (
            f"{RED}  Could not reach Ollama at {host}.{RESET}\n"
            f"{DIM}  Is it installed and running? Get it at https://ollama.com\n"
            f"  Then run:  ollama serve   (it usually auto-starts){RESET}"
        )
    if "not found" in msg.lower() or "pull" in msg.lower():
        return (
            f"{RED}  Model '{model}' isn't available.{RESET}\n"
            f"{DIM}  Pull it once with:  ollama pull {model}{RESET}"
        )
    return f"{RED}  Ollama error: {msg}{RESET}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="LLMWall guarded chatbot using a local Ollama model.")
    parser.add_argument("--model", default="llama3.2", help="Ollama model name (default: llama3.2)")
    parser.add_argument("--host", default="http://localhost:11434", help="Ollama base URL")
    parser.add_argument("--stage2", action="store_true", help="Enable semantic detection.")
    args = parser.parse_args(argv)

    _enable_ansi()
    wall = LLMWall(enable_stage2=args.stage2)
    if args.stage2:
        print(f"{DIM}  loading LLMWall semantic model (first run downloads it)…{RESET}")
        wall.warmup()

    banner(args.model, args.host)

    # Conversation history sent to the model. A blocked prompt is NEVER added,
    # so an injection can't poison the context for later turns.
    messages: List[dict] = [
        {"role": "system", "content": "You are a helpful, concise assistant."}
    ]

    while True:
        try:
            line = input(f"  {BOLD}you ›{RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line.lower() in {"quit", "exit", ":q"}:
            break

        result = wall.scan(line)
        show_scan(result)

        if result.is_injection:
            print(f"  {RED}🤖 (request refused — it never reached the model){RESET}\n")
            continue

        messages.append({"role": "user", "content": line})
        try:
            reply = ollama_chat_stream(args.host, args.model, messages)
            messages.append({"role": "assistant", "content": reply})
        except Exception as err:  # noqa: BLE001 - show a friendly hint, keep chatting
            messages.pop()  # roll back the unanswered user turn
            print(hint_for_error(err, args.host, args.model) + "\n")

    print(f"{DIM}  bye 👋{RESET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
