import os
import sys

# Make the `ips` package importable without installing.
SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
