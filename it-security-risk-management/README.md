# IT Security and Risk Management (CNC 419): AI GRC and resilience platform

Setup (from this folder):

    python -m pip install -r requirements.txt
    python -m pytest -q
    python search.py "who do we tell after a data leak"
    python serve.py        # API on http://127.0.0.1:8000, documentation on /docs

The first search downloads a small language model (about 80 MB) that runs locally.

All company data in `data/` is synthetic. The texts in `data/frameworks/` are short paraphrases written for this
project, not the official wording of the standards and laws.
