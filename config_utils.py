import json
import os

CONFIG_PATH = os.path.join(os.path.dirname(__file__), 'config.json')


def load_script_config(script_name, defaults=None):
    """Load configuration for a given script from CONFIG_PATH."""
    if defaults is None:
        defaults = {}
    data = {}
    if os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH, 'r') as f:
            try:
                all_cfg = json.load(f)
                data = all_cfg.get(script_name, {})
            except Exception:
                data = {}
    result = defaults.copy()
    result.update(data)
    return result
