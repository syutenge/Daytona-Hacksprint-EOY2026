"""Shared helpers: load your .env and build clients for each sponsor.

You should not need to edit this file. Put your keys in .env instead.
"""
import os
import sys

from dotenv import load_dotenv

load_dotenv()

QWEN_BASE_URL = os.getenv("QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
QWEN_MODEL = os.getenv("QWEN_MODEL", "qwen-plus")
NOSANA_BASE_URL = os.getenv("NOSANA_BASE_URL", "https://inference.nosana.com/v1")
NOSANA_MODEL = os.getenv("NOSANA_MODEL", "")


def need(name: str) -> str:
    """Return an env var, or stop with a friendly message if it is missing."""
    value = os.getenv(name, "").strip()
    if not value or value.startswith("paste-"):
        sys.exit(f"\n[missing] {name} is not set. Open .env and paste your key after {name}=\n")
    return value


def qwen_client():
    from openai import OpenAI
    return OpenAI(api_key=need("QWEN_API_KEY"), base_url=QWEN_BASE_URL)


def nosana_client():
    from openai import OpenAI
    return OpenAI(api_key=need("NOSANA_API_KEY"), base_url=NOSANA_BASE_URL)


def daytona_client():
    from daytona import Daytona, DaytonaConfig
    return Daytona(DaytonaConfig(api_key=need("DAYTONA_API_KEY")))


def ask(client, model: str, prompt: str, system: str = "You are a helpful assistant. Be brief.") -> str:
    """Send one chat message to any OpenAI-compatible API and return the reply text."""
    reply = client.chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
    )
    return reply.choices[0].message.content
