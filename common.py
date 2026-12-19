"""Shared helpers: load your .env and build clients for each sponsor.

You should not need to edit this file. Put your keys in .env instead.
"""
import os

from dotenv import load_dotenv

load_dotenv()

QWEN_BASE_URL = os.getenv("QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
QWEN_MODEL = os.getenv("QWEN_MODEL", "qwen-plus")
NOSANA_BASE_URL = os.getenv("NOSANA_BASE_URL", "https://inference.nosana.com/v1")
NOSANA_MODEL = os.getenv("NOSANA_MODEL", "")

# The agent harness uses whichever OpenAI-compatible provider LLM_* points at (DeepSeek by default).
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.deepseek.com")
LLM_MODEL = os.getenv("LLM_MODEL", "deepseek-chat")


class ConfigError(RuntimeError):
    """Raised when a required environment variable / API key is missing."""


def need(name: str) -> str:
    """Return an env var, or raise ConfigError with a friendly message if missing."""
    value = os.getenv(name, "").strip()
    if not value or value.startswith("paste-"):
        raise ConfigError(f"[missing] {name} is not set. Open .env and paste your key after {name}=")
    return value


def qwen_client():
    from openai import OpenAI
    return OpenAI(api_key=need("QWEN_API_KEY"), base_url=QWEN_BASE_URL)


def llm_client():
    from openai import OpenAI
    return OpenAI(api_key=need("LLM_API_KEY"), base_url=LLM_BASE_URL)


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
    return reply.choices[0].message.content or ""
