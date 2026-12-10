"""The Crosswire BYOC reconciler: one process beside a relay, with outbound connections only.

It pulls a signed desired state from the control plane, applies the difference with the relay's
own admin CLI (ncli) and nostr-mailbox's keeper commands, and pushes a receipt. See README.md.
"""
