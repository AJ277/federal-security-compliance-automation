import json
import hashlib
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "data/raw/nist_800_53_rev5.json"
OUTPUT = ROOT / "data/processed/security_controls.json"


def extract_controls(node, family=None, parent=None):
    for group in node.get("groups", []):
        yield from extract_controls(
            group, family or group["id"], parent
        )

    for control in node.get("controls", []):
        control_id = control["id"]

        yield {
            "id": control_id,
            "title": control["title"],
            "family": family or control_id.split("-")[0],
            "parent_id": parent,
            "type": "enhancement" if parent else "base",
            "parts": control.get("parts", []),
            "parameters": control.get("params", []),
            "properties": control.get("props", []),
            "links": control.get("links", [])
        }

        yield from extract_controls(
            control, family, control_id
        )


def main():
    raw = CATALOG.read_bytes()
    document = json.loads(raw.decode("utf-8-sig"))
    catalog = document["catalog"]
    metadata = catalog["metadata"]

    controls = list(extract_controls(catalog))
    ids = [control["id"] for control in controls]

    if not controls:
        raise ValueError("No security controls found")

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate control IDs found")

    families = Counter(c["family"] for c in controls)
    types = Counter(c["type"] for c in controls)

    result = {
        "source": {
            "title": metadata["title"],
            "version": metadata.get("version"),
            "oscal_version": metadata.get("oscal-version"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "release": "oscal-content v1.5.0"
        },
        "total_controls": len(controls),
        "controls": controls
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    OUTPUT.write_text(
        json.dumps(result, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("\n=== NIST OSCAL CATALOG ===")
    print("Title:", metadata["title"])
    print("Version:", metadata.get("version"))
    print("OSCAL version:", metadata.get("oscal-version"))

    print("\n=== INGESTION RESULTS ===")
    print("Control families:", len(families))
    print("Base controls:", types["base"])
    print("Control enhancements:", types["enhancement"])
    print("Total controls:", len(controls))

    print("\n=== CONTROLS BY FAMILY ===")

    for family, count in sorted(families.items()):
        print(f"{family.upper():15} {count}")

    print("\n=== VALIDATION ===")
    print("Duplicate IDs: 0")
    print("SHA256:", result["source"]["sha256"])
    print("Output:", OUTPUT)
    print("Catalog ingestion completed successfully.")


if __name__ == "__main__":
    main()
