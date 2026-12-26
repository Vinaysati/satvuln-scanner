"""Regenerate the synthetic examples from the packaged fixture generator."""
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from satvuln.lab import generate

if __name__ == "__main__":
    generate(Path(__file__).resolve().parent / "lab_mission")
    print("Generated safe synthetic lab fixtures in examples/lab_mission/")
