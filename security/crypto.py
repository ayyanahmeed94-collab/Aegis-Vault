import hashlib
import hmac
import json

from cryptography.fernet import Fernet

import config


def sign(text):
    return hmac.new(config.HMAC_KEY, text.encode(), hashlib.sha256).hexdigest()


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def verify(text, signature):
    return hmac.compare_digest(sign(text), signature.strip())


def _fernet():
    import base64
    key = base64.urlsafe_b64encode(config.VAULT_KEY)
    return Fernet(key)


def seal(vault):
    payload = json.dumps(vault, sort_keys=True).encode()
    return _fernet().encrypt(payload)


def unseal(vault):
    if not vault:
        return {}
    payload = _fernet().decrypt(vault)
    return json.loads(payload.decode())

