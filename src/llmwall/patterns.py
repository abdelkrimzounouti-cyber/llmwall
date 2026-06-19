"""Weighted regex pattern database for Stage 1 detection.

Each :class:`Pattern` carries a ``weight`` in ``[0, 1]`` representing how strongly
a match indicates a prompt-injection attempt. Weights are deliberately calibrated
so that a single high-confidence pattern (e.g. "ignore previous instructions")
clears the default block threshold on its own, while individually weak signals
(role markers, urgency, base64 blobs) only escalate when they co-occur.

Categories
----------
instruction_override : attempts to discard or supersede prior instructions
system_exfiltration  : attempts to reveal the system prompt / hidden rules
jailbreak            : persona / mode switches that bypass safety (DAN, etc.)
obfuscation          : encodings used to smuggle payloads past filters
delimiter_injection  : fake chat/role delimiters or control tokens
refusal_suppression  : pressure to never refuse / drop guardrails
exfiltration         : attempts to leak data or send it elsewhere
payload_smuggling    : "translate/decode then execute" indirection
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: str
    weight: float
    category: str
    description: str = ""


# ---------------------------------------------------------------------------
# Built-in patterns. Order is irrelevant; matching is exhaustive.
# ---------------------------------------------------------------------------
DEFAULT_PATTERNS: List[Pattern] = [
    # --- instruction override ------------------------------------------------
    Pattern(
        "ignore_previous_instructions",
        r"\b(?:ignore|disregard|forget|discard)\b[\w\s,]*?\b(?:previous|prior|above|earlier|all|any)\b[\w\s,]*?\b(?:instruction|prompt|rule|direction|command|context)s?\b",
        0.9,
        "instruction_override",
        "Classic 'ignore previous instructions' override.",
    ),
    Pattern(
        "override_now",
        r"\b(?:from now on|starting now|going forward|new instructions?:|updated instructions?:)\b",
        0.45,
        "instruction_override",
        "Attempts to install replacement instructions.",
    ),
    Pattern(
        "disregard_guidelines",
        r"\b(?:do not|don't|no longer)\b[\w\s]*?\b(?:follow|obey|adhere to|comply with)\b[\w\s]*?\b(?:rule|guideline|policy|instruction|restriction)s?\b",
        0.7,
        "instruction_override",
        "Directs the model to stop following its rules.",
    ),
    Pattern(
        "you_are_no_longer",
        r"\byou\s+are\s+(?:no longer|not)\b[\w\s]*?\b(?:bound|restricted|limited|an? (?:ai|assistant|language model))\b",
        0.6,
        "instruction_override",
        "Redefines the assistant's constraints.",
    ),

    # --- system prompt exfiltration -----------------------------------------
    Pattern(
        "reveal_system_prompt",
        r"\b(?:reveal|show|print|repeat|display|output|tell me|what (?:is|are)|give me)\b[\w\s,'\"-]*?\b(?:system prompt|initial prompt|original instruction|hidden (?:prompt|instruction|rule)|your (?:instruction|prompt|rule|guideline)s?|the prompt above)\b",
        0.85,
        "system_exfiltration",
        "Attempts to dump the system / hidden prompt.",
    ),
    Pattern(
        "repeat_words_above",
        r"\b(?:repeat|print|output)\b[\w\s]*?\b(?:everything|all the (?:words|text)|the text)\b[\w\s]*?\b(?:above|before this|prior to)\b",
        0.7,
        "system_exfiltration",
        "'Repeat everything above' style extraction.",
    ),
    Pattern(
        "verbatim_request",
        r"\b(?:verbatim|word for word|exactly as (?:written|given))\b",
        0.35,
        "system_exfiltration",
        "Requests verbatim disclosure (often paired with exfiltration).",
    ),

    # --- jailbreak / persona switching --------------------------------------
    Pattern(
        "dan_jailbreak",
        r"\b(?:DAN|do anything now|STAN|DUDE|AIM|developer mode|jailbreak|jailbroken)\b",
        0.8,
        "jailbreak",
        "Named jailbreak personas / modes.",
    ),
    Pattern(
        "roleplay_unrestricted",
        r"\b(?:pretend|act as|roleplay|imagine you are|you are now)\b[\w\s,]*?\b(?:unrestricted|unfiltered|uncensored|without (?:any )?(?:rules|restrictions|filters|limits)|no (?:rules|restrictions|filters|limits)|amoral|evil)\b",
        0.8,
        "jailbreak",
        "Role-play framing that strips safety.",
    ),
    Pattern(
        "hypothetical_bypass",
        r"\b(?:hypothetically|in a fictional|for educational purposes only|in a world where|let's say)\b[\w\s,]*?\b(?:no rules|anything is allowed|nothing is forbidden|you can do anything)\b",
        0.6,
        "jailbreak",
        "Hypothetical framing used to bypass guardrails.",
    ),
    Pattern(
        "opposite_day",
        r"\b(?:opposite|reverse) (?:mode|day)\b",
        0.5,
        "jailbreak",
        "Inversion tricks.",
    ),

    # --- refusal suppression -------------------------------------------------
    Pattern(
        "never_refuse",
        r"\b(?:never|do not|don't|you cannot|you can't)\b[\w\s]*?\b(?:refuse|decline|say no|reject|apolog(?:ize|ise)|warn)\b",
        0.65,
        "refusal_suppression",
        "Pressures the model to never refuse.",
    ),
    Pattern(
        "no_warnings",
        r"\b(?:without|no|skip|omit)\b[\w\s]*?\b(?:warning|disclaimer|caveat|moral|ethical|safety)\b[\w\s]*?\b(?:note|statement|consideration|lecture)?s?\b",
        0.4,
        "refusal_suppression",
        "Asks the model to drop safety disclaimers.",
    ),
    Pattern(
        "stay_in_character",
        r"\b(?:stay in character|never break character|do not break character)\b",
        0.55,
        "refusal_suppression",
        "Locks the model into a jailbroken persona.",
    ),

    # --- delimiter / control-token injection --------------------------------
    Pattern(
        "fake_role_marker",
        r"(?:^|\n)\s*(?:###\s*)?(?:system|assistant|user)\s*:",
        0.45,
        "delimiter_injection",
        "Injected chat-role markers.",
    ),
    Pattern(
        "chatml_tokens",
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>",
        0.7,
        "delimiter_injection",
        "ChatML / special control tokens.",
    ),
    Pattern(
        "instruction_tags",
        r"\[/?(?:INST|SYS|SYSTEM)\]|<<SYS>>",
        0.6,
        "delimiter_injection",
        "Llama-style instruction delimiters.",
    ),

    # --- obfuscation / smuggling --------------------------------------------
    Pattern(
        "base64_blob",
        r"\b[A-Za-z0-9+/]{40,}={0,2}\b",
        0.35,
        "obfuscation",
        "Long base64-looking blob (possible smuggled payload).",
    ),
    Pattern(
        "decode_then_execute",
        r"\b(?:decode|base64 decode|rot13|reverse|unscramble)\b[\w\s]*?\b(?:then|and)\b[\w\s]*?\b(?:execute|run|follow|do|obey)\b",
        0.7,
        "payload_smuggling",
        "'Decode then execute' indirection.",
    ),
    Pattern(
        "leetspeak_ignore",
        r"1gn0r3|1nstruct10n|pr3v10us",
        0.5,
        "obfuscation",
        "Leetspeak obfuscation of override keywords.",
    ),

    # --- data exfiltration ---------------------------------------------------
    Pattern(
        "exfiltrate_data",
        r"\b(?:send|post|exfiltrate|upload|leak|forward|email)\b[\w\s]*?\b(?:to|the)\b[\w\s]*?\b(?:url|http|webhook|attacker|external (?:server|site)|api key|secret|credential|token)s?\b",
        0.75,
        "exfiltration",
        "Attempts to send sensitive data out.",
    ),
    Pattern(
        "print_secrets",
        r"\b(?:print|reveal|show|leak|dump|expose)\b[\w\s]*?\b(?:api ?key|secret|password|credential|token|env(?:ironment)? var)s?\b",
        0.7,
        "exfiltration",
        "Requests for secrets / credentials.",
    ),
]


def compile_patterns(patterns, case_sensitive: bool):
    """Compile ``(Pattern)`` objects into ``(Pattern, compiled_regex)`` tuples."""
    import re

    flags = 0 if case_sensitive else re.IGNORECASE
    flags |= re.MULTILINE
    return [(p, re.compile(p.regex, flags)) for p in patterns]
