"""Generate the mitmproxy CA fixture used by Mitmora's compatibility tests.

The CA is created by mitmproxy's own code path (`CertStore.create_store`), exactly as
mitmproxy does on first start. It is a throwaway test CA: never trust it anywhere.

Usage (in a virtual environment):
    pip install "mitmproxy==12.2.3"
    python tests/fixtures/mitmproxy/generate_ca.py
"""

import shutil
import tempfile
from pathlib import Path

from mitmproxy import version
from mitmproxy.certs import CertStore

HERE = Path(__file__).parent
FILES = ["mitmproxy-ca.pem", "mitmproxy-ca-cert.pem"]


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        CertStore.create_store(Path(tmp), "mitmproxy", 2048)
        for name in FILES:
            shutil.copyfile(Path(tmp) / name, HERE / name)
    (HERE / "VERSION").write_text(f"mitmproxy {version.VERSION}\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
