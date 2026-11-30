"""Small context manager for model phases.

The model client is synchronous, so this records phase boundaries without
pretending to stream tokens.  The deadline enforcement remains in budget.py.
"""
from contextlib import contextmanager


@contextmanager
def model_wait(stage):
    yield
