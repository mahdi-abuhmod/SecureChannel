from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]

def load_vectors(name: str):
    with open(ROOT / "test_vectors" / name, "r", encoding="utf-8") as f:
        return json.load(f)
