"""Test configuration. Tests run in debug mode so the public development keys are accepted.
Production startup refuses those keys (see app/core/config.py)."""
import os

os.environ.setdefault("AGENTFENCE_DEBUG", "true")
