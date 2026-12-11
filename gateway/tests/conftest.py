"""Import the gateway package from this repository, hydrate.py from its scripts/ (the hosted page's
other renderer), and nostr-mailbox from NOSTR_MAILBOX_SRC."""
import os
import sys
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
if os.environ.get("NOSTR_MAILBOX_SRC"):
    sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
sys.path.insert(0, str(repo))
sys.path.insert(0, str(repo / "scripts"))
