**PUBLIC REPO — do not push without approval.**

# nostr-relay-deploy

- Operator values (domains, cluster, storage and priority classes, kubeconfig paths) live only in
  `*.local.toml` and `.build/`, both gitignored. Templates carry `{{ placeholders }}` and example
  values (`relay.example.com`). Never write an operator value into a tracked file, a test or a commit
  message.
- Before every commit: `python3 scripts/hydrate.py --check-clean`. Tests that need secret-shaped
  strings build them from pieces so this repository's own check stays green.
- Checks: `ruff check .`, `pytest -q` (root, gateway and reconciler tests; Docker for ncli,
  `NOSTR_MAILBOX_SRC` for LoopbackRelay), and
  `python3 scripts/hydrate.py --example --profile preview --target all && python3 scripts/hydrate.py --check-clean`.
- `scripts/` is standard library only (Python 3.12+). The gateway's dependencies are the `gateway`
  group in `pyproject.toml`, held to `gateway/requirements.txt` (its image) by `[tool.uv]` constraints.
- The reconciler is `reconciler/`: `contract.py` is `crosswire.control/v1`, shared with the control
  plane, so a change to it changes `reconciler/README.md` and `tests/fixtures/desired-state.v1.json`
  with it. Its dependencies are the `reconciler` group, held to `reconciler/requirements.txt`. Its
  one operator seam is `[reconciler]`, which is optional: without it nothing of it is rendered.
- The Web Console is `templates/console/`: `body.html`, `style.css` and the scripts `hydrate.py`
  joins in `CONSOLE_SCRIPTS` order inside one strict-mode function and admits by SHA-256 in its CSP.
  Its only operator seam is `[console]`; it names no vendor, product site or third-party origin.
  The gateway assembles the hosted variant itself (`gateway/hosted_console.py`,
  `SERVE_HOSTED_CONSOLE`), and a gateway test holds it to hydrate.py's byte for byte: a change to
  how hydrate.py assembles the hosted page changes `gateway/hosted_console.py` with it.
- The names `nostr-relay`, `nostr-relay-signing`, `nostr-relay-config`, the pod `nostr-relay-0` and the
  StatefulSet's immutable fields are what a zero-downtime apply against the live StatefulSet depends
  on. Do not rename them.
- The two edge filters (`templates/compose/Caddyfile`, `templates/kubernetes/ingressroute.yaml`)
  change together; the tests hold them to one table. The single container (`render/`,
  `render.yaml`, docs/deploy-to-render.md) fills the same Caddyfile for its own port
  (`hydrate.single_container_files`), plus `/healthz`, and is held to that table too. Its start,
  `render/entrypoint.py`, is standard library only, like `scripts/`.
- `--apply` and `kubectl apply` change live infrastructure: run them only with the operator's approval.
