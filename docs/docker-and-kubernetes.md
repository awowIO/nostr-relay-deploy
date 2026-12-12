# Deploying ncli with Docker or Kubernetes

Both targets run the digest-pinned ncli image as UID/GID 65532 with a read-only root
filesystem. Each relay needs its own data store and signing key. Run examples from the
repository root unless a step names another directory.

On a dedicated host (`relay_path = ""`), Caddy and Traefik send
`Strict-Transport-Security: max-age=31536000` on relay and console responses. Browsers
remember HTTPS for this host for a year. This policy leaves subdomains alone. When the
relay shares a host under a path, set HSTS at the edge that owns the whole host.

## Docker Compose and Caddy

1. Prepare a host with Docker Engine, Compose v2 and OpenSSL. Set the relay hostname's
   DNS records to that host and allow inbound TCP 80 and 443 for Caddy's automatic TLS.
   Members connect on 443. The relay's own port 5500 stays inside the Compose network.

2. Copy the example config, edit the hostname, display name and Compose limits, and
   render the stack. This example deploys a standalone relay with the default output
   layout. For a profiled stack, add the profile and config flags and copy that tree.

   ```bash
   cp -i relay.toml.example relay.local.toml
   "${EDITOR:-vi}" relay.local.toml
   python3 scripts/hydrate.py --target compose
   ```

3. Copy the contents of `.build/compose/`, including `.env.example`, to a dedicated
   directory on the Docker host. From that directory, prepare storage and the initial
   signing key. The subshell creates a private `.env` and refuses to replace one that
   already exists. For an existing relay, restore its data and original key.

   ```bash
   sudo install -d -m 0750 -o 65532 -g 65532 data
   (
     set -eC
     umask 077
     signing_key=$(openssl rand -hex 32)
     { grep '^RELAY_HOST=' .env.example && printf 'RELAY_SIGNING_KEY=%s\n' "$signing_key"; } > .env
   )
   ```

4. Validate the rendered stack, start it and request its NIP-11 document.

   ```bash
   docker compose config --quiet && docker compose up -d
   docker compose ps
   relay_host=$(sed -n 's/^RELAY_HOST=//p' .env)
   curl -fsS -H 'Accept: application/nostr+json' "https://$relay_host/"
   ```

   With `relay_path` set, the relay's root is that path: ask at `https://$relay_host/wire`
   for a `relay_path` of `/wire`, and give members `wss://$relay_host/wire`. Keep `RELAY_HOST`
   in `.env` equal to `relay_host`. `relay.yaml` names it as the address of every blob under a
   path, so a new host is a new hydration.

5. From the same host, enroll the operator and create an invite. Use the absolute path
   to the active Compose file. Back up `.env`, `data/` and Caddy's certificate volume.
   For two isolated Compose stacks, use separate hosts. On one Docker daemon the
   project names, bind addresses and published ports would also need coordination.

   ```bash
   mailbox_home="$HOME/.nostr-mailbox-compose"
   nostr-mailbox --home "$mailbox_home" setup --relay "wss://$relay_host" \
     --campaign my-campaign --compose "$PWD/compose.yaml"
   nostr-mailbox --home "$mailbox_home" relay check
   nostr-mailbox --home "$mailbox_home" invite --code-file "$HOME/compose-member.invite"
   ```

## Kubernetes StatefulSet and Traefik

1. Prepare a cluster with kubectl access, a provisioner for a ReadWriteOnce PVC,
   Traefik's `IngressRoute` and `Middleware` CRDs, a `websecure` entry point and either a
   working TLS resolver or a provisioned certificate in Traefik's TLS store.
   Use a NetworkPolicy-capable CNI. For a fleet relay, give Traefik a private ingress
   reachable only through the cluster or VPN. All clients must trust its certificate.

2. Prepare the internal configuration. Set `relay_host` and `[kubernetes]` values
   for `kubeconfig`, `context`, `namespace`, storage class and size, Traefik namespace,
   pod selector and certificate resolver. Enable `traefik_egress_network_policy`
   only when the selected ingress pods already have restricted egress. Their first
   egress policy would otherwise restrict all their other destinations. The policy is
   named `<namespace>-backend` in the Traefik namespace, so each relay on a cluster, in
   a namespace of its own, keeps its own. The relay's namespace also gets a default-deny
   policy, so a pod added there later starts with no traffic at all.

   Set `cert_resolver` to the Traefik resolver name, or explicitly set `cert_resolver = ""`
   to render `tls: {}` when the cluster already provides the certificate. Verify the
   certificate and chain for every advertised name, including aliases. An HTTPS redirect
   requires a successful TLS handshake on the alias first. Configure alias routes and
   certificates separately. The relay accepts only its configured host.

   To keep an existing access policy on every route, set
   `ingress_middlewares = ["response-headers", "access-gate"]` under `[kubernetes]`.
   Create these Traefik Middleware resources in the relay namespace first. They run in
   list order after the dedicated host's HSTS middleware and before any path rewrite
   or blob cache override. The gate must handle WebSocket upgrades and signed requests.
   Omit the list or use `[]` for no extra middleware.

   Set `web_console = true` to serve the Web Console at the root and both join paths: one
   page hydrate.py assembles from `templates/console/`, with its own script and style
   admitted by SHA-256 in its Content-Security-Policy. It runs as its own Deployment and
   Service (`nostr-relay-console`, port 8080) on a digest-pinned unprivileged nginx with a
   read-only root, no service-account token, no signing Secret and no relay volume, and a
   NetworkPolicy that admits Traefik only and allows no egress. The IngressRoute then sends
   WebSocket upgrades and NIP-11 requests at `/` to the relay and browsers to the console.
   Turning it on changes none of the relay's objects, and a new page rolls out without
   dropping a socket.

   The console needs `[console]` in the configuration. `title` names its header and page
   (`""` shows `relay_name`), and `landing` is the tab a bare address opens (`"viewer"`,
   `"relay"` or `"switchboard"`). `request_access_url` (`""` for none) shows a visitor without an invite where
   to ask for one: an `https://` URL or a `mailto:` address. `extra_script` (`{}` for none)
   loads one more script, `{ src = "https://…", origins = [...], frame_origins = [...] }`.
   Its `origins` must include the origin of `src`, and they are added to the policy's script,
   style, font, image and connect sources; `frame_origins` become its frame sources.
   Nothing else is added, and hydration refuses a value that is not a plain https origin.

   To serve the relay under a path of a host it shares, set the top-level `relay_path`, for
   example `relay_path = "/wire"` with `relay_host = "app.example.com"`. Clients sign
   `wss://app.example.com/wire` in NIP-42, which the StatefulSet sets as `NCLI_NIP11_URL`.
   Every route of the IngressRoute then sits under the path, with whole-segment matches, so
   `/wire/` and `/wirex` are not its root. ncli answers its WebSocket, NIP-11 and Blossom at its
   own root paths only, so two Traefik Middlewares in the relay's namespace take the path off:
   `nostr-relay-path-root` sets a request for `/wire` itself to `/`, and
   `nostr-relay-path-strip` turns `/wire/upload` into `/upload` and `/wire/<sha256>` into
   `/<sha256>`. At `/wire` only a WebSocket upgrade and a NIP-11 request reach the relay.
   `relay.yaml` turns ncli's own page off (`homepage: false`) and sets `blossom.publicURL` to
   `https://<relay_host><relay_path>`, because ncli would otherwise derive blob addresses from
   the host alone. The IngressRoute routes nothing outside the path. Whatever else routes the
   host, such as an application at its root, answers there, including requests under the path
   that these routes leave out.

   With `web_console = true` and a path, the console serves the hosted page at `/wire`,
   `/wire/`, `/wire/join` and `/wire/join/` (nginx still serves `/`, `/join` and `/join/`). It has
   no tabs, so the full console's `/docs`, `/managed` and `/about` stay shut under the path. It is
   assembled from `core.js`, `ui.js`, `workspace.js` and `hosted.js` only, and from `body.html`
   without the regions between `<!-- raw-keys -->` and `<!-- /raw-keys -->`. The page shows the
   signed-in workspace and never takes, reads or keeps a secret key or a room key. It asks its
   origin for its principal at `[console] principal_url`, a path on the same origin such as
   `/api/v1/principal`, which hydration requires for this page and refuses without a path. Its
   Content-Security-Policy connects to the page's own origin only (`connect-src 'self'`, plus
   any `extra_script` origins).

   On every blob download, with or without a path, a third Middleware,
   `nostr-relay-blob-no-store`, replaces ncli's `Cache-Control: public, max-age=31536000,
   immutable` with `private, no-store`. The Caddyfile does the same with
   `header >Cache-Control "private, no-store"`. A blob is members-only, and the relay's header
   would let a shared cache keep one and serve it to anyone.

   To keep a relay off every Traefik entry point, set `ingress_enabled = false`. The tree
   then has no IngressRoute, so no request to any entry point ever reaches the relay,
   whatever the hostname. A request for the relay's hostname there is answered by
   whatever else routes that host, or by nothing. Members reach the relay at its own
   port 5500 instead, with no TLS of its own:

   - In the cluster, at the Service, `ws://nostr-relay.<namespace>.svc:5500`.
   - On a private network or VPN, at `external_ips`, for example a node's private
     interface: `ws://<external IP>:5500`. kube-proxy answers there with
     `externalTrafficPolicy: Local`, so only the node running the relay answers. Pin the
     relay to the node that holds the address with `relay_node_selector`. Kubernetes
     neither assigns nor routes the address: it must already reach that node, and no
     public address belongs in the list. Kubernetes 1.36 deprecates `externalIPs` and
     warns on every apply. kube-proxy still implements them.

   `direct_sources` lists the networks the relay's NetworkPolicy admits on 5500, and
   nothing else gets through: for example the private network, the VPN's address once
   its router has rewritten it, and the pod network for in-cluster clients. With
   `Local`, the relay sees each client's own source address, not the node's, so the list
   means what it says. Without ingress, the console and the Traefik egress policy are
   refused, and an external IP needs at least one source. With neither ingress nor
   sources, only `kubectl port-forward` reaches the relay. The port's whole surface is
   the gated relay: it reads and writes nothing before NIP-42 and membership, and it
   serves no admin or metrics path there.

   Clients still sign the relay's `wss://<relay_host><relay_path>` URL in NIP-42, and blob
   authorizations still name `relay_host`: give a nostr-mailbox trust file
   `relay = "ws://<address>:5500"`, `relay_auth_url = "wss://<relay_host><relay_path>"` and
   `allow_cleartext = true`. The port is ncli's own, so `relay` has no path. Turning ingress off changes the relay's NetworkPolicy, the
   kustomization and, with external IPs, the Service, and removes the IngressRoute and
   the Traefik egress policy. The relay's pod template is unchanged, so no pod restarts. An apply never deletes: remove
   the old IngressRoute, and the `<namespace>-backend` policy in the Traefik namespace,
   yourself. `--verify` refuses while the IngressRoute is left.

   ```bash
   cp -i relay.toml.example relay.internal.local.toml
   "${EDITOR:-vi}" relay.internal.local.toml
   python3 scripts/hydrate.py --config relay.internal.local.toml --profile internal --target kubernetes
   kubectl kustomize .build/internal/kubernetes
   ```

3. Apply to the intended context. The hydrator applies the namespace, creates the
   signing Secret if absent, runs a server-side dry run of the kustomization, and
   applies the rendered tree. It preserves an existing signing key. Keep a protected
   backup of the Secret and PVC for recovery.

   ```bash
   python3 scripts/hydrate.py --config relay.internal.local.toml --profile internal --target kubernetes --apply
   ```

4. Once the pod is ready, verify its StatefulSet revision and NIP-11 response from
   the private network. Verification connects directly to the configured hostname.
   With `relay_path` it asks `https://<relay_host><relay_path>`, and the console at that path
   and its `/join/`. For a port-forward, supply a local HTTP URL using `--verify-url` to check
   NIP-11; ncli answers it at `/`, whatever the path.
   With `web_console = true` it also reads the console's Deployment, and fetches the root, join
   and documentation pages as a browser would. Each must have a policy that
   admits its own script and style. `--verify-url` skips that page check. Without
   ingress, verification asks `http://<first external IP>:5500/` instead, and checks that
   no IngressRoute of the relay is left. A relay with neither ingress nor external IPs
   is verified through `kubectl -n <namespace> port-forward svc/nostr-relay :5500` and
   `--verify --verify-url http://127.0.0.1:<port>/`.

   ```bash
   python3 scripts/hydrate.py --config relay.internal.local.toml --profile internal --target kubernetes --verify
   ```

   There is one writer and one PVC. The `OnDelete` strategy lets the current pod keep
   serving after a manifest update. If verification reports a pending revision, schedule
   recreation of `nostr-relay-0` in the configured namespace and verify again. Its
   connections drop while the pod restarts. The StatefulSet's volume claim template,
   including its storage class and size, must match the live template on reapply.

   `avoid_control_plane` is only a preference: when no other node fits, either pod may
   still land anywhere, autoscaled nodes included. To keep each pod on nodes you choose, set
   `relay_node_selector` and `console_node_selector` to the labels those nodes carry. They
   render as each pod template's `nodeSelector`, a requirement. With no matching node the
   pod stays Pending rather than moving elsewhere. The relay's volume must be attachable on
   the selected node. A zonal volume attaches only in its own zone, which its
   PersistentVolume's node affinity names. Changing the relay's selector is a template
   change like any other. The pod moves when `nostr-relay-0` is next deleted, and the
   console's Deployment rolls by itself.

5. On the operator machine, point kubectl at the same cluster as the hydrator. The
   mailbox CLI has its own Kubernetes connection settings. Give it a kubeconfig whose
   current context selects this cluster, and supply the exact relay namespace. Replace
   the sample hostname and namespace below with the internal config's values.

   ```bash
   fleet_host=relay.fleet.example.net
   fleet_namespace=nostr-relay
   fleet_home="$HOME/.nostr-mailbox-fleet"
   kubectl config current-context
   nostr-mailbox --home "$fleet_home" --persona fleet-operator setup \
     --relay "wss://$fleet_host" --campaign fleet --kubectl --namespace "$fleet_namespace"
   nostr-mailbox --home "$fleet_home" --persona fleet-operator relay check
   nostr-mailbox --home "$fleet_home" --persona fleet-operator invite --code-file "$HOME/fleet.invite"
   ```

Send the invite privately. The recipient can use the mailbox CLI with the invite file
or the join link. Browser onboarding at the relay's `/join/` path is available on
Kubernetes with `web_console = true`.
[Member access and compatibility](relay-protocol.md)
