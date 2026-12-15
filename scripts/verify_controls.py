import json
from pathlib import Path

path = Path("data/processed/security_controls.json")
data = json.loads(path.read_text(encoding="utf-8"))

selected = [
    "ac-2", "ac-3", "ac-6",
    "au-2", "au-6", "cm-2",
    "ia-2", "ir-4", "ra-5",
    "si-2", "si-4", "cp-9"
]

controls = {c["id"]: c for c in data["controls"]}

print("\n=== INITIAL ASSESSMENT CONTROLS ===\n")

for control_id in selected:
    control = controls.get(control_id)

    if control:
        print(f'{control_id.upper():8} {control["title"]}')
    else:
        print(f"{control_id.upper():8} NOT FOUND")

found = sum(c in controls for c in selected)

print(f"\nControls verified: {found}/{len(selected)}")

if found != len(selected):
    raise SystemExit("Validation failed")

print("Initial control validation passed.")
