"""Step 1 (Qwen Cloud): ask a Qwen model a question.

Run: python 01_qwen_hello.py "Give me 3 hackathon ideas about food waste"
"""
import sys

from common import QWEN_MODEL, ConfigError, ask, qwen_client

question = " ".join(sys.argv[1:]) or "In one sentence, what can I build in a 4-hour hackathon?"

print(f"Asking {QWEN_MODEL}...\n")
try:
    print(ask(qwen_client(), QWEN_MODEL, question))
except ConfigError as exc:
    sys.exit(f"\n{exc}\n")
