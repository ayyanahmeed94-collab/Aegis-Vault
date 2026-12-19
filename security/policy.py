ROLES = {
    "intern": {"read_only": False},
    "junior": {"read_only": False, "dashboard": True},
    "developer": {"read_only": False, "dashboard": True},
    "auditor": {"read_only": True, "dashboard": True},
    "security_officer": {"read_only": False, "dashboard": True},
    "admin": {"read_only": False, "dashboard": True, "admin": True},
}


def check(role, prompt):
    rules = ROLES.get(role)
    if rules is None:
        return "unknown role"
    if not isinstance(prompt, str) or not prompt.strip():
        return "prompt is empty"
    if rules.get("read_only"):
        return "role is read-only"
    return None
