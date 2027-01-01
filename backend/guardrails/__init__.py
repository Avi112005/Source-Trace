"""Centralised AI guardrails for Source Trace.

Defence in depth: nothing here relies on the model obeying instructions.
  normalize - canonicalise untrusted text (Unicode tricks, chat-template tokens)
  detect    - heuristic injection / jailbreak / social-engineering screening
  output    - post-model scanning: leaks, secrets, markdown exfiltration, grounding
  history   - HMAC-signed assistant turns and size-bounded conversation history
  schemas   - strict structured output for model responses code consumes
"""
