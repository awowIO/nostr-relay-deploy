"""The hosted page, served by the gateway itself (SERVE_HOSTED_CONSOLE=true).

On the origin with a base path (PUBLIC_PATH, e.g. `/wire` on a company origin whose root is the
Console's), a browser at `<base>`, `<base>/`, `<base>/join` or `<base>/join/` gets the hosted page:
the signed-in workspace, which holds no key and signs in to the gateway with the Console's principal
(gateway/principal.py), asked of the Console at PRINCIPAL_URL on the same origin. A spoke then needs
no console Deployment, nginx or ConfigMap of its own for it.

It is the page scripts/hydrate.py renders for a relay under a path (`console_parts(hosted=True)`,
`console_html`, `console_policy`) with no [console] title, extra script or request-access link and
`principal_url = PRINCIPAL_URL`: assembled here at startup from templates/console/, which the image
carries, and byte for byte the same (gateway/tests hold the two to each other). Its
Content-Security-Policy admits its one inline script and its one inline style by SHA-256 and lets
it connect to its own origin alone, and it goes out with the headers hydrate.py's nginx sends
(templates/kubernetes/console-nginx.conf). Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import html
import re
from dataclasses import dataclass
from pathlib import Path

SERVE_ENV = "SERVE_HOSTED_CONSOLE"
# Where the page's sources are: templates/console/ beside this package, in the repository and in the
# image (gateway/Dockerfile copies it to /opt/app/templates/console).
CONSOLE_DIR = Path(__file__).resolve().parent.parent / "templates" / "console"
# The path on the page's own origin where it asks the Console for a principal ([console] principal_url).
PRINCIPAL_URL = "/api/v1/auth/principal"
# The gateway's routes for it, under the base: the base itself (its ASGI path is "" once the base is
# the root_path, gateway/perimeter.py), its root, and its join paths (an invite link's page).
ROUTES = ("", "/", "/join", "/join/")
# hydrate.py's CONSOLE_BODY, CONSOLE_STYLE, HOSTED_CONSOLE_SCRIPTS, HOSTED_TITLE and RAW_KEYS.
BODY, STYLE = "body.html", "style.css"
SCRIPTS = ("core.js", "ui.js", "workspace.js", "hosted.js")
TITLE = "Crosswire"
RAW_KEYS = ("<!-- raw-keys -->", "<!-- /raw-keys -->")
# The body's `data-landing`, which the hosted page's scripts do not read: it has no tabs.
LANDING = "relay"
# hydrate.py's _workspace_crumb: the way back to the origin's root, the company workspace.
CRUMB = ('<a class="crumb" id="workspace-home" href="/" title="Back to your workspace">Workspace</a>'
         '<span class="crumb-sep" aria-hidden="true">/</span>')
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9_]+)\s*\}\}")


class ConsoleError(Exception):
    """The hosted page cannot be assembled from templates/console/; the message says what to fix."""


@dataclass(frozen=True)
class HostedPage:
    html: bytes
    policy: str                         # its Content-Security-Policy

    @property
    def headers(self) -> dict[str, str]:
        """What templates/kubernetes/console-nginx.conf sends with it, the type aside."""
        return {"Content-Security-Policy": self.policy, "Cache-Control": "no-cache",
                "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


def sha256_source(text: str) -> str:
    """A CSP hash source for an inline element's text, as a browser hashes it (UTF-8)."""
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def _read(directory: Path, name: str) -> str:
    path = directory / name
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConsoleError(f"{path} is missing: {SERVE_ENV}=true serves the hosted page assembled from it") from exc


def _without_raw_keys(body: str) -> str:
    """body.html without the regions between a RAW_KEYS opening line and its closing line, the
    marker lines included (hydrate.py's without_raw_keys, whose checks the same file passes)."""
    opening, closing = RAW_KEYS
    out, opened_at = [], None
    for number, line in enumerate(body.splitlines(keepends=True), start=1):
        marker = line.strip()
        if marker not in RAW_KEYS:
            if opening in line or closing in line:
                raise ConsoleError(f"{BODY} line {number}: a raw-keys marker must stand alone on its line")
            if opened_at is None:
                out.append(line)
            continue
        if (marker == opening) == (opened_at is not None):
            raise ConsoleError(f"{BODY} line {number}: {marker} opens inside, or closes outside, a raw-keys region")
        opened_at = number if marker == opening else None
    if opened_at is not None:
        raise ConsoleError(f"{BODY} line {opened_at}: {opening} is never closed")
    return "".join(out)


def _render(text: str, values: dict[str, str]) -> str:
    """hydrate.py's render: `{{ name }}` filled in; a `_block` placeholder alone on its line becomes
    its value's lines at that indentation, or no line at all."""
    def lookup(name: str) -> str:
        if name not in values:
            raise ConsoleError(f"{BODY} uses {{{{ {name} }}}}, which the hosted page does not set")
        return values[name]

    out: list[str] = []
    for line in text.splitlines(keepends=True):
        whole = _PLACEHOLDER.fullmatch(line.strip())
        if whole and whole.group(1).endswith("_block"):
            indent = line[: len(line) - len(line.lstrip())]
            out.extend(f"{indent}{block_line}\n" if block_line else "\n"
                       for block_line in lookup(whole.group(1)).splitlines())
            continue
        out.append(_PLACEHOLDER.sub(lambda m: lookup(m.group(1)), line))
    return "".join(out)


def hosted_page(base: str, relay_url: str, directory: Path = CONSOLE_DIR) -> HostedPage:
    """The hosted page for a gateway under `base` (PUBLIC_PATH) whose relay is `relay_url`
    (RELAY_PUBLIC_URL, the NIP-42 URL the page shows), and its policy; or ConsoleError."""
    if not base:
        raise ConsoleError(f"the hosted page lives under a base path (PUBLIC_PATH): {SERVE_ENV}=true needs one")
    style = _read(directory, STYLE)
    scripts = {name: _read(directory, name) for name in SCRIPTS}
    for name, text in [(STYLE, style), *scripts.items()]:
        # Inline in the page, a closing tag would end the <style> or <script> element early.
        if re.search(r"</(?:style|script)", text, re.IGNORECASE):
            raise ConsoleError(f"{directory / name} holds a closing </style or </script tag, which would end the "
                               "page's inline element")
    script = "(function () {\n'use strict';\n" + "".join(scripts.values()) + "})();\n"
    body = _render(_without_raw_keys(_read(directory, BODY)), {
        "console_title_html": html.escape(TITLE),
        "console_home_href": html.escape(f"{base}/"),
        "console_crumb_block": CRUMB,
        "console_landing": LANDING,
        "console_base": html.escape(base),
        "console_relay_url": html.escape(relay_url),
        "console_principal_url": html.escape(PRINCIPAL_URL),
        "request_access_block": "",
    })
    page = ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="color-scheme" content="light">\n'
            f'<meta name="referrer" content="no-referrer">\n<title>{html.escape(TITLE)}</title>\n'
            f'<style>{style}</style>\n</head>\n<body>{body}'
            f'<script>{script}</script>\n</body>\n</html>\n')
    policy = "; ".join([
        "default-src 'none'",
        f"script-src {sha256_source(script)}",
        f"style-src {sha256_source(style)}",
        "img-src 'self' data:",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ])
    return HostedPage(html=page.encode("utf-8"), policy=policy)
