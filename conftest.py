import os
import sys
import tempfile
from pathlib import Path

tmp = tempfile.mkdtemp()
os.environ.update(SECRET_KEY="test-secret-key-material-at-least-32-bytes",
                  HMAC_KEY="test-hmac-key-material-at-least-32-bytes", VAULT_KEY="11" * 32, GEMINI_API_KEY="",
                  DATABASE_URL=f"sqlite:///{tmp}/test.db", AUDIT_HEAD=f"{tmp}/head")
sys.path.insert(0, str(Path(__file__).parent))
