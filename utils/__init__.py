"""
Pure helpers for the containers plugin.

Nothing in this package may import CTFd, Flask, SQLAlchemy or docker-py:
the modules here hold decision logic (flag verdicts, port specs, validation)
so it can be unit-tested without a running CTFd.
"""
