"""Real-time intrusion prevention system with early-flow detection.

The same flow-tracking and feature-extraction code (``flow`` and ``features``)
is used by the offline trainer, the test suite, and the live pipeline, so the
features a model is trained on are byte-for-byte the features it sees live.
"""

__version__ = "0.1.0"
