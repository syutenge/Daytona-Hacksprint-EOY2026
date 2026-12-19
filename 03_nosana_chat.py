"""Step 3 (Nosana): talk to an open-source model running on Nosana GPUs.

Nosana's inference API is OpenAI-compatible, so it is the same code as Qwen
with a different base URL, key and model name.

Run: python 03_nosana_chat.py "Explain GPUs to a 10-year-old"
"""
import sys

from common import NOSANA_MODEL, ConfigError, ask, need, nosana_client

try:
    need("NOSANA_MODEL")
    client = nosana_client()
except ConfigError as exc:
    sys.exit(f"\n{exc}\n")

question = " ".join(sys.argv[1:]) or "Say hello in three languages."

print(f"Asking {NOSANA_MODEL} on Nosana...\n")
print(ask(client, NOSANA_MODEL, question))
