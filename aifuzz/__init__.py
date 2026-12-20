"""AIFuzz - AI-led fuzzing system with a verifiable agent harness.

Public entry points:
  * ``python -m aifuzz`` / ``aifuzz`` CLI (see ``aifuzz.cli``)
  * ``aifuzz.validator`` - harness validator gates (libFuzzer, AFL++, honggfuzz)
  * ``aifuzz.scope`` - where-to-look / where-not-to-look scope maps
  * ``aifuzz.verify`` - independent verification of agent bug/coverage claims
  * ``aifuzz.triage`` - crash triage, minimization and reporting
  * ``aifuzz.mcp_server`` - Model Context Protocol server for AI agents
"""

__version__ = "0.2.0"
