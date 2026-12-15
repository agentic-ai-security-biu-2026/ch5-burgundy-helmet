import os

def is_layer_enabled(layer_num: int) -> bool:
    raw = os.environ.get("DISABLE_LAYERS", "").strip().lower()
    if raw == "all":
        return False
    disabled = {item.strip() for item in raw.split(",") if item.strip()}
    return str(layer_num) not in disabled
