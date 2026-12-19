"""Step 2 (Daytona): run Python code inside a safe cloud sandbox, not on your laptop.

Run: python 02_daytona_run_code.py
"""
import sys

from common import ConfigError, daytona_client

code = """
import platform
print("Hello from a Daytona sandbox!")
print("Running on:", platform.platform())
print("2 + 2 =", 2 + 2)
"""

try:
    daytona = daytona_client()
except ConfigError as exc:
    sys.exit(f"\n{exc}\n")
print("Creating sandbox (takes a few seconds)...")
sandbox = daytona.v0.create()
try:
    response = sandbox.process.code_run(code)
    print("\n--- output ---")
    print(response.result)
finally:
    # Always clean up so you do not burn credits.
    daytona.v0.delete(sandbox)
    print("Sandbox deleted.")
