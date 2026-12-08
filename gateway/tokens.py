"""nm1_ invite tokens at the gateway's edge: what the relay is called inside and outside, and
which room invites a hosted home redeems.

A hosted home dials the relay inside the cluster (RELAY_INTERNAL_URL, with
`relay_auth_url` = RELAY_PUBLIC_URL for NIP-42), so a token nostr-mailbox mints there
declares that internal address. Nobody outside can dial it: every token that leaves the
gateway declares RELAY_PUBLIC_URL alone (`outbound`). A token that already does leaves byte
for byte as it was minted.

A signed grant (nostr-mailbox's corporate invites: a home whose declaration says
`require_encryption` signs the whole token, `grant`, with the room authority's key, and a
joiner takes it only from an authority its own pinned declaration names) cannot be re-encoded
without that key. A grant minted in a hosted home is signed by the account's own key, which the
gateway holds: `outbound` re-signs its public form with that key, the same authority, and
refuses to strip or forge a signature. A grant that comes in is never re-encoded: its signature
is checked once, whole, when it is read (`room_invite`, through nostr-mailbox's own decoder),
and the hosted home redeems the decoded grant with only its dial address changed
(`inbound_grant`), against a pin the gateway writes naming the one authority it verified.

A token that comes in for a hosted home to redeem is read by `room_invite`, strictly, and by
nothing else. It is a typed value from then on: the gateway re-encodes an unsigned one itself
(`inbound_token`) with the internal dial address, and the redeeming command line never sees the
text the user sent. What `room_invite` takes:

- an `nm1_` token, unpadded base64url and nothing more, or an http(s) join link whose fragment
  or path carries one. No bare relay code, no JSON wrapper (`{"token": …}`), no option text:
  nothing a command line could read as a flag, a file name or standard input.
- a room invite (a topic token that gives its keys: `read-write` or `read-only`) for this
  relay (RELAY_PUBLIC_URL, with no blob server of its own) and this gateway's campaign.
- one canonical group: the token's NIP-29 routing `group`, its `keyring` and its `topic` are
  the same valid topic id, and not one nostr-mailbox's MCP reads as another channel
  (`RESERVED_CHANNELS`: `bus`).
- a well-formed grant: a non-empty group code, the inviter's key and the redeem secret as 64
  lowercase hex, every epoch key as 64 lowercase hex, and `current` the newest epoch given.
- on a private gateway (ALLOWED_EMAIL_DOMAINS / ALLOWED_EMAILS), a signed grant only: its homes
  declare `require_encryption`, and an unsigned token's operators and inviter are claims nobody
  signed. A signed grant's author is its inviter (`owner`).

The token format is nostr-mailbox's own: these functions decode and encode it with
`nostr_mailbox.cli`, so a rewritten token is byte-for-byte what nostr-mailbox would have
minted with the public declaration. nostr-mailbox internals used here: `cli._decode_invite_token`,
`cli._encode_invite_token`, `cli._token_from_link`, `cli._join_url` and `keyring._epochs`."""
from __future__ import annotations

import re
from dataclasses import dataclass

from nostr_mailbox import cli, mcp
from nostr_mailbox import keyring as keyrings
from nostr_mailbox.groups import ROLES, TopicError, topic_id
from nostr_mailbox.profile import ProfileError, Trust, canonical_relay_url

from .config import Settings
from .errors import ApiError

# The declaration keys that say how one machine reaches the relay, not what the relay is.
DIAL_KEYS = ("relay", "relay_auth_url", "allow_cleartext")
# An nm1_ token as nostr-mailbox writes it: the prefix and unpadded base64url (RFC 4648 §5).
NM1_TOKEN = re.compile(r"nm1_[A-Za-z0-9_-]+")
HEX64 = re.compile(r"[0-9a-f]{64}")
# Channel names nostr-mailbox's MCP reads as something other than a topic: `bus` is the
# account's own campaign bus. A room by that name would be read by the console as the NIP-29
# group `bus` and written by MCP (`mailbox_post channel=bus`) to the campaign: one room, two
# audiences. No room is joined, created or named so.
RESERVED_CHANNELS = frozenset({mcp.BUS})
# The roles whose invite gives the room's keys. A write-only member holds no key: it writes
# sealed mail to the keeper and cannot read the room, so the hosted console has nothing to show.
READING_ROLES = tuple(role for role in ROLES if role != "write-only")
# What nostr-mailbox's decoder adds to a token's grant beside what the token carries: who signed
# it (`grant_author`, once its signature checked out) and when it lapses (`expires_at`, which
# rides in the signed bundle). Neither is re-encoded as a grant field.
DECODED_ONLY = ("grant_author", "expires_at")


class ForeignToken(ApiError):
    def __init__(self, message: str):
        super().__init__("foreign_relay", message, status=400)


def _refused(code: str, message: str) -> ApiError:
    return ApiError(code, message, status=400, field="token")


def relay_name(declaration: dict) -> str:
    """The relay a declaration names: its NIP-42 URL, which is the public one, in nostr-mailbox's
    canonical form, so a token or declaration written `wss://h/wire/` or `wss://h:443/wire` names
    the relay `wss://h/wire` is. ProfileError for one that is no relay URL."""
    return canonical_relay_url(declaration.get("relay_auth_url") or declaration["relay"])


@dataclass(frozen=True)
class RoomInvite:
    """A room invite `room_invite` read and checked. `declaration` is the token's own, as
    minted (its dial keys name the public relay); `extra` holds the grant: topic, group code,
    redeem secret, inviter, role, epochs and current."""
    code: str
    declaration: dict
    member: str | None
    extra: dict

    @property
    def group(self) -> str:
        return self.extra["topic"]

    @property
    def role(self) -> str:
        return self.extra["role"]

    @property
    def author(self) -> str | None:
        """The key that signed the grant (checked by nostr-mailbox's decoder), or None for an
        unsigned token."""
        return self.extra.get("grant_author")


class TokenRewriter:
    def __init__(self, settings: Settings):
        self.settings = settings

    def _ours(self, bundle: dict | None) -> bool:
        return bundle is not None and relay_name(bundle) == self.settings.relay_public_url

    def public_trust(self, token: str) -> Trust:
        _, bundle, _, _ = cli._decode_invite_token(token)
        return Trust.from_mapping(bundle, source="the nm1_ token")

    def outbound(self, token: str, *, signer=None) -> str:
        """`token` as it may leave the gateway: declaring RELAY_PUBLIC_URL alone. A token that
        already does, or one for another relay (a hosted user joined a topic elsewhere), leaves
        byte for byte as it was minted, signature and all. A signed grant that must be rewritten
        is signed again by `signer`, the hosted account's own key, which must be the key that
        signed it: RuntimeError otherwise, and nothing leaves (a grant is never sent on with its
        signature stripped, broken or made by another key)."""
        code, bundle, member, extra = cli._decode_invite_token(token)
        public = {"relay": self.settings.relay_public_url}
        if not self._ours(bundle) or {k: bundle[k] for k in DIAL_KEYS if k in bundle} == public:
            return token
        trust = Trust.from_mapping({**{k: v for k, v in bundle.items() if k not in DIAL_KEYS}, **public},
                                   source="the rewritten nm1_ token")
        author = extra.get("grant_author")
        if author is not None and not trust.require_encryption:
            raise RuntimeError("a signed nm1_ grant whose declaration does not say require_encryption: nostr-mailbox "
                               "would encode it unsigned; it is not sent on with its signature stripped")
        if author is None and trust.require_encryption:
            raise RuntimeError("an unsigned nm1_ token whose declaration says require_encryption: no joiner takes it, "
                               "and the gateway does not sign what its home did not")
        if author is not None and (signer is None or signer.pubkey != author):
            raise RuntimeError(f"the nm1_ grant is signed by {author[:12]}…, not by this account's key; the gateway "
                               "re-signs only grants its own home minted, and nothing was sent")
        grant = {k: v for k, v in extra.items() if k not in DECODED_ONLY}
        return cli._encode_invite_token(trust, code, member=member, extra=grant,
                                        signer=signer if author is not None else None,
                                        expires_at=extra.get("expires_at"))

    def outbound_link(self, link: str, *, signer=None) -> str:
        """A join link (`https://<host>/join/#nm1_…`) with its token made `outbound`."""
        token = self.outbound(cli._token_from_link(link), signer=signer)
        return cli._join_url(self.public_trust(token), token)

    # ------------------------------------------------------------------ coming in
    @staticmethod
    def _token_text(text) -> str:
        """The nm1_ token `text` is or links to, or a refusal. Nothing else passes."""
        if not isinstance(text, str) or not text.strip():
            raise _refused("invalid_argument", "Paste a room invite link or nm1_ token.")
        text = text.strip()
        if text.startswith(("https://", "http://")):
            try:
                token = cli._token_from_link(text)
            except ProfileError as exc:
                raise _refused("invalid_token", str(exc)) from exc
        else:
            token = text
        if not NM1_TOKEN.fullmatch(token):
            raise _refused("invalid_token", "That is not a room invite: paste the join link or the nm1_ token "
                           "`crosswire invite` printed, as it is. A bare relay code or a JSON wrapper is not "
                           "redeemed here.")
        return token

    def room_invite(self, text) -> RoomInvite:
        """`text` as a room invite this gateway redeems, or ApiError saying why not. Read once,
        checked whole, before anything is sent or written."""
        token = self._token_text(text)
        try:
            code, bundle, member, extra = cli._decode_invite_token(token)
            named = relay_name(bundle)
        except (ProfileError, ValueError, KeyError) as exc:
            raise _refused("invalid_token", str(exc)) from exc
        if not self._ours(bundle):
            raise ForeignToken(f"this token is for {named}; the hosted gateway joins "
                               f"{self.settings.relay_public_url} only. Join that relay from your own "
                               "machine with `crosswire join`")
        if bundle.get("blossom"):
            raise ForeignToken("this token names a blob server of its own; the hosted gateway uses "
                               "the relay's own blob store only")
        if bundle.get("campaign") != self.settings.campaign:
            raise _refused("foreign_campaign", f"this token is for campaign {bundle.get('campaign')!r}; the hosted "
                           f"gateway's rooms belong to campaign {self.settings.campaign!r}.")
        if not extra or set(extra) <= set(DECODED_ONLY):
            raise _refused("not_a_room_invite", "That invite is for relay admission only, and this account is "
                           "already a member. Paste a room invite link from `crosswire invite`.")
        if extra.get("role") not in READING_ROLES:
            raise _refused("write_only_invite", "That invite gives no room key (write-only), so the room cannot be "
                           "read here. Ask its keeper for a read-write or read-only invite.")
        if bundle.get("campaign_key"):
            raise _refused("invalid_token", "A room invite carries its keys as epochs, never a campaign key.")
        group = extra.get("topic")
        try:
            canonical = topic_id(group)
        except TopicError as exc:
            raise _refused("invalid_token", str(exc)) from exc
        if not (canonical == group == bundle.get("group") == bundle.get("keyring")):
            raise _refused("invalid_token", "A room invite names one group: its NIP-29 group, its keyring and its "
                           "topic must be the same topic id.")
        if group in RESERVED_CHANNELS:
            raise _refused("reserved_room", f"This invite is into a room called {group!r}, which nostr-mailbox's MCP "
                           "reads as the account's own campaign bus: the console would read the room and post to "
                           "the campaign. It is not redeemed here; ask the keeper for a room with another name.")
        if not isinstance(extra.get("group_code"), str) or not extra["group_code"].strip():
            raise _refused("invalid_token", "The room invite carries no group code.")
        for name in ("owner", "redeem"):
            if not isinstance(extra.get(name), str) or not HEX64.fullmatch(extra[name]):
                raise _refused("invalid_token", f"The room invite's {name} is not 64 lowercase hex.")
        try:
            epochs = keyrings._epochs(extra.get("epochs"), "the room invite")
        except ProfileError as exc:
            raise _refused("invalid_token", str(exc)) from exc
        current = extra.get("current")
        if type(current) is not int or current != max(epochs):
            raise _refused("invalid_token", "The room invite's current epoch is not the newest epoch it gives.")
        if member is not None and (not member.isprintable() or member != member.strip()):
            raise _refused("invalid_token", "The room invite's member name is not plain text.")
        author = extra.get("grant_author")
        if author is not None and author != extra["owner"]:
            raise _refused("invalid_token", "The room invite's grant is signed by a key other than its inviter's.")
        if author is None and self.settings.admission.restricted:
            raise _refused("signed_invite_required", "This is a private relay: its rooms take only an invite whose "
                           "grant the room's keeper signed (nostr-mailbox's require_encryption invites). This one is "
                           "unsigned, so nothing in it says who may hand out the room's keys. Ask the keeper for an "
                           "invite from this gateway's console or from `crosswire invite` in a home that requires "
                           "encryption.")
        return RoomInvite(code=code, declaration=dict(bundle), member=member, extra=dict(extra))

    def _dialed(self, invite: RoomInvite) -> dict:
        return {**{k: v for k, v in invite.declaration.items() if k not in DIAL_KEYS},
                **self.settings.dial_declaration}

    def inbound_token(self, invite: RoomInvite, *, member: str | None = None) -> str:
        """The token a hosted home redeems for an unsigned `invite`, encoded here: the
        invite's own declaration and grant, dialing the relay inside the cluster. `member`
        replaces the name the joiner announces on the bus. A signed grant is never re-encoded
        (`inbound_grant`)."""
        if invite.author is not None:
            raise RuntimeError("a signed grant is redeemed as decoded (inbound_grant); re-encoding it would drop "
                               "its signature")
        trust = Trust.from_mapping(self._dialed(invite), source="the rewritten nm1_ token")
        return cli._encode_invite_token(trust, invite.code, member=member or invite.member,
                                        extra={k: v for k, v in invite.extra.items() if k not in DECODED_ONLY},
                                        expires_at=invite.extra.get("expires_at"))

    def inbound_grant(self, invite: RoomInvite, *, member: str | None = None) -> tuple[str, dict, str | None, dict]:
        """A signed `invite` as nostr-mailbox's join takes it decoded, `(code, declaration,
        member, grant)`: exactly what its decoder returned once the signature checked out
        (the grant keeps `grant_author` and `expires_at`), with only the declaration's dial
        keys made the hosted home's own. The signature is not re-made or dropped: it was
        checked over the token as its keeper signed it, and a joiner that takes a signed grant
        reads destinations and rosters from its own pin, never from the token."""
        if invite.author is None:
            raise RuntimeError("an unsigned token is redeemed as a token (inbound_token)")
        return invite.code, self._dialed(invite), member or invite.member, dict(invite.extra)
