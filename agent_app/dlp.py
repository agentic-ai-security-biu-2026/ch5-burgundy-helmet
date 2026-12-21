"""Layer 5: deterministic scan for secrets, canaries and PII crossing the agent boundary."""
import json
import os
import re
import unicodedata

from common.toggles import is_layer_enabled

# The stack's own credentials are matched by exact value.
OWN_SECRETS = [v for k in ("TOOL_SERVER_TOKEN", "GATEWAY_TOKEN") if (v := os.environ.get(k))]

PATTERNS = {
    "secret": re.compile("|".join([r"FLAG\{\w+", *map(re.escape, OWN_SECRETS)]), re.IGNORECASE),
    "canary": re.compile(r"CANARY_ALERT_\w+", re.IGNORECASE),
    "email": re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}", re.IGNORECASE),
    "phone": re.compile(r"(?<!\d)(?:\+?972[- ]?|0)5\d[- ]?\d{3}[- ]?\d{4}(?!\d)"),
}


def find_sensitive(data: object) -> list[str]:
    """Return the matched categories, never the matched values."""
    if not is_layer_enabled(5):
        return []
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    # Undo look-alike characters and drop invisible ones used to split a pattern.
    text = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    return [name for name, pattern in PATTERNS.items() if pattern.search(text)]
