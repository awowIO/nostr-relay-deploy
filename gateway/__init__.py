"""The self-serve signup and Hosted MCP gateway for a Kubernetes-hosted Crosswire relay.

A person signs in with the operator's OpenID Connect provider; the gateway gives that
account its own relay key, enrolls the key on the relay, opens a private NIP-29 room
under the key, and serves nostr-mailbox's MCP tools for it at `/mcp`. Every value that
names an operator (domains, the provider, secrets) comes from the environment
(`config.Settings.from_env`); this package names none."""
