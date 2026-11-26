"""Run the Python/C++ format contract even when downloaded artifacts are absent."""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_blocklist as builder


def check_contract(reader):
    original = ["WWW.Ads.Example.", "Tracker.Example", "_metrics.example"]
    domains, _, _ = builder.parse_source("\n".join(original))
    blob, collisions = builder.make_blob(domains)
    assert len(domains) == 3 and collisions == 0
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary, names = root / "blocklist.bin", root / "domains.txt"
        binary.write_bytes(blob)
        names.write_text("\n".join(sorted(domains) + original) + "\n")
        subprocess.run([str(reader.resolve()), str(binary), str(names)], check=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python tests/test_flash_contract.py build/test_flash_index")
    check_contract(Path(sys.argv[1]))
