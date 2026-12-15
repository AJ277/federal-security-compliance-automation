import hashlib
import http.client
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HOST = "raw.githubusercontent.com"

REMOTE_PATH = (
    "/usnistgov/oscal-content/v1.5.0/"
    "nist.gov/SP800-53/rev5/json/"
    "NIST_SP-800-53_rev5_catalog.json"
)

EXPECTED_SHA256 = (
    "01f37cf90ea99d92242c936cbfbdebcc338eef1f71454e2acac36cc56e9bc062"
)

EXPECTED_SIZE = 10442037
OUTPUT = ROOT / "data/raw/nist_800_53_rev5.json"


def download_catalog():
    connection = http.client.HTTPSConnection(
        HOST, timeout=120
    )

    try:
        connection.request("GET", REMOTE_PATH)
        response = connection.getresponse()

        if response.status != 200:
            raise RuntimeError(
                f"Unexpected HTTP status: {response.status}"
            )

        return response.read(EXPECTED_SIZE + 1)

    finally:
        connection.close()


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    if OUTPUT.exists():
        data = OUTPUT.read_bytes()
        print("Using existing NIST catalog.")
    else:
        print("Downloading official NIST OSCAL catalog.")
        data = download_catalog()

    if len(data) != EXPECTED_SIZE:
        raise ValueError("Unexpected catalog size")

    actual = hashlib.sha256(data).hexdigest()

    if actual != EXPECTED_SHA256:
        raise ValueError("Catalog integrity verification failed")

    OUTPUT.write_bytes(data)

    print("Catalog SHA256:", actual)
    print("Catalog size:", len(data), "bytes")
    print("Catalog integrity verification passed.")


if __name__ == "__main__":
    main()
