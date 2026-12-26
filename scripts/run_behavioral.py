#!/usr/bin/env python3
"""Unified bounded offline YAML behavioral replay."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from behavioral.engine import main

if __name__ == "__main__":
    raise SystemExit(main())
