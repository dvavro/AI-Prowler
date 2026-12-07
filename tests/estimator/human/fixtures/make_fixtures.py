"""Make the human-style tests' fixtures (spec §5.5): the seven multi-sheet plan sets and the three takeoff exports.

    python tests\\estimator\\human\\fixtures\\make_fixtures.py

Then record what the engine and importer read from them (see test_human_fixtures.py).
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import plans  # noqa: E402
import takeoff_exports  # noqa: E402

if __name__ == "__main__":
    for g, p in plans.build(HERE).items():
        print(f"plan set {g:<3} {p.name}  ({p.stat().st_size:,} bytes)")
    for n, p in takeoff_exports.build(HERE).items():
        print(f"export      {n}")
