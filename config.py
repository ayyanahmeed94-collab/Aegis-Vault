import os
from dotenv import load_dotenv

load_dotenv()


def _required(name):
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required setting {name}; copy .env.example to .env and configure it.")
    return value


SECRET_KEY = _required("SECRET_KEY")
HMAC_KEY = _required("HMAC_KEY").encode()
if len(SECRET_KEY.encode()) < 32 or len(HMAC_KEY) < 32:
    raise RuntimeError("SECRET_KEY and HMAC_KEY must each contain at least 32 bytes.")

try:
    VAULT_KEY = bytes.fromhex(_required("VAULT_KEY"))
except ValueError as exc:
    raise RuntimeError("VAULT_KEY must be 64 hexadecimal characters.") from exc
if len(VAULT_KEY) != 32:
    raise RuntimeError("VAULT_KEY must decode to exactly 32 bytes.")

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
BLOCK_THRESHOLD = 60
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///aegisvault.db")
AUDIT_HEAD = os.getenv("AUDIT_HEAD", "audit.head")
APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
SESSION_COOKIE_SECURE = APP_ENV == "production" or os.getenv("COOKIE_SECURE", "").lower() in {
    "1", "true", "yes", "on",
}
