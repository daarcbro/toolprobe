from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()

SANDCOVERY_API_KEY: str = os.getenv("SANDCOVERY_API_KEY", "").strip()
SANDCOVERY_BASE_URL: str = os.getenv(
    "SANDCOVERY_BASE_URL", "https://www.sandcovery.com/api/v1"
).rstrip("/")
SANDCOVERY_SLUG: str = os.getenv("SANDCOVERY_SLUG", "sandcovery/2x4:fastest").strip()
SANDCOVERY_TTL_SECONDS: int = int(os.getenv("SANDCOVERY_TTL_SECONDS", "300"))

WELLKNOWN_MCP_URL: str = os.getenv(
    "WELLKNOWN_MCP_URL", "https://wellknown.network/mcp"
).strip()

PUBLIC_BASE_URL: str = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")

# Abuse guardrails for the public deployment (your Sandcovery/Gemini keys pay for every audit).
# Arbitrary stdio commands are OFF by default: anyone could otherwise run any command in a box on your key.
ALLOW_CUSTOM_STDIO: bool = os.getenv("ALLOW_CUSTOM_STDIO", "false").strip().lower() in ("1", "true", "yes")
AUDITS_PER_MINUTE_PER_IP: int = int(os.getenv("AUDITS_PER_MINUTE_PER_IP", "6"))
MAX_GLOBAL_AUDITS_PER_MINUTE: int = int(os.getenv("MAX_GLOBAL_AUDITS_PER_MINUTE", "24"))
MAX_CONCURRENT_SANDBOXES: int = int(os.getenv("MAX_CONCURRENT_SANDBOXES", "3"))
MAX_REMOTE_RESPONSE_BYTES: int = int(os.getenv("MAX_REMOTE_RESPONSE_BYTES", "1048576"))  # 1 MiB cap
REQUEST_TIMEOUT_SECONDS: float = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "20"))
