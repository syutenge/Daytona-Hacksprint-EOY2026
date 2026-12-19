"""Step 0: check which sponsor keys you have set. Run: python 00_check_setup.py"""
import os
import sys

from dotenv import load_dotenv

if not os.path.exists(".env"):
    sys.exit("No .env yet. Copy .env.example to .env and paste your keys.")

load_dotenv()

checks = {
    "Agent LLM": ["LLM_API_KEY"],
    "Qwen Cloud": ["QWEN_API_KEY"],
    "Daytona": ["DAYTONA_API_KEY"],
    "Nosana": ["NOSANA_API_KEY", "NOSANA_MODEL"],
}

print(f"Python {sys.version.split()[0]}")
for sponsor, names in checks.items():
    missing = [n for n in names if not os.getenv(n, "").strip() or os.getenv(n, "").startswith("paste-")]
    status = "ready" if not missing else "missing " + ", ".join(missing)
    print(f"  {sponsor:<11} {status}")
print("  Alook       runs on your laptop: see 04_alook.md")
print("\nFill in what is missing, then try the numbered scripts in order.")
