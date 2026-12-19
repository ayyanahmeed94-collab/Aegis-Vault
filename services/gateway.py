import logging

import config
from security import audit, crypto, firewall, policy, redactor
from . import llm

log = logging.getLogger(__name__)


def inspect(role, prompt):
    sanitized_prompt, redactions = redactor.redact(prompt)
    score, reasons = firewall.scan(prompt)
    denial = policy.check(role, prompt)
    if denial:
        reasons.append(denial)

    blocked = bool(denial) or score >= config.BLOCK_THRESHOLD
    return {
        "blocked": blocked,
        "score": score,
        "reasons": reasons,
        "sanitized": sanitized_prompt,
        "redaction_count": len(redactions),
    }


def handle(role, prompt, user_id=None):
    inspection = inspect(role, prompt)
    blocked = inspection["blocked"]
    status, answer = "blocked" if blocked else "allowed", ""
    if not blocked:
        try:
            answer, _ = redactor.redact(llm.ask(inspection["sanitized"]), label="LEAKED")
        except Exception:
            log.exception("model call failed")
            status = "error"
            inspection["reasons"].append("model unavailable, try again")
    shown = answer.strip()
    entry = audit.record(
        role=role,
        status=status,
        prompt=inspection["sanitized"],
        response=answer,
        vault=None,
        user_id=user_id,
    )
    return {
        "blocked": blocked,
        "status": status,
        "score": inspection["score"],
        "reasons": inspection["reasons"],
        "sanitized": inspection["sanitized"],
        "redaction_count": inspection["redaction_count"],
        "answer": shown,
        "sha256": crypto.sha256(shown),
        "signature": crypto.sign(shown),
        "log_id": entry.id,
    }
