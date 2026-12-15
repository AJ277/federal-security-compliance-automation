import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MODULES = [
    "src.oscal_ingest",
    "src.database",
    "src.assessment_objectives",
    "src.assessment_engine",
    "src.risk_assessment",
    "src.reporting",
    "src.dashboard"
]


def run(args):
    print("\n>>>", " ".join(args), flush=True)

    subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        check=True
    )


def main():
    run(["scripts/download_catalog.py"])

    for module in MODULES:
        run(["-m", module])

    run([
        "-m", "unittest", "discover",
        "-s", "tests", "-v"
    ])

    print("\n=== PIPELINE SUMMARY ===")
    print("Catalog integrity: PASSED")
    print("Application stages completed:", len(MODULES))
    print("Automated testing: PASSED")
    print("ALL PIPELINE STAGES PASSED")


if __name__ == "__main__":
    main()
