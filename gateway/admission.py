"""Who may hold an account on this gateway: ALLOWED_EMAIL_DOMAINS and ALLOWED_EMAILS.

Neither set: the gateway is public, as it always was. Anyone the provider signs in gets an
account, and nothing here is consulted. Either one set: the gateway is private. It admits a
person only when one token carries both an email address and `email_verified: true`, and the
address is listed in ALLOWED_EMAILS or its domain is listed in ALLOWED_EMAIL_DOMAINS. Every
other case is refused: no address, an unverified one, one this module cannot read strictly,
a subdomain of a listed domain, and a lookalike.

The parsing is strict, because a lenient parser can widen an allowlist without anyone noticing:
- ASCII only, checked before anything is lowercased. `str.lower` folds some non-ASCII letters
  into ASCII ones (KELVIN SIGN, U+212A, becomes "k"), so a lowercased Unicode domain could pass
  for a listed one.
- Exactly one "@". The local part is an unquoted dot-atom (RFC 5322 §3.2.3). The domain is a
  DNS host name of two or more labels, with no trailing dot and no address literal.
- A domain matches by equality, never by suffix. `evil-example.com`, `example.com.evil.test` and
  `sub.example.com` do not match `example.com`.
- Domains and whole addresses are compared without regard to ASCII case, as DNS and mail hosts
  compare them.
- `email_verified` must be the JSON value true. The string "true" or the number 1 is refused."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import ApiError

# RFC 5322 §3.2.3 atext: the characters an unquoted local part may hold, in dot-separated runs.
_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
LOCAL_PART = re.compile(rf"{_ATEXT}(?:\.{_ATEXT})*")
# RFC 1035 §2.3.1 as RFC 1123 §2.1 relaxed it: a label is 1 to 63 letters, digits and hyphens,
# starting and ending with a letter or digit. This pattern is matched after lowercasing.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")
# RFC 1035 §2.3.4: 255 octets on the wire, so 253 characters as text. RFC 5321 §4.5.3.1.1: 64 for
# a local part. RFC 5321 §4.5.3.1.3: a 256-octet path less its angle brackets gives 254 for an address.
DOMAIN_MAX, LOCAL_MAX, ADDRESS_MAX = 253, 64, 254
DOMAINS_ENV, EMAILS_ENV = "ALLOWED_EMAIL_DOMAINS", "ALLOWED_EMAILS"


def dns_name(text: str) -> str:
    """`text` as a domain, lowercased, or ValueError naming what is wrong with it."""
    if not text.isascii():
        raise ValueError("is not ASCII (write an internationalized domain in its xn-- form)")
    domain = text.lower()
    if len(domain) > DOMAIN_MAX or not DOMAIN.fullmatch(domain):
        raise ValueError("is not a DNS host name of two or more labels")
    if domain.rsplit(".", 1)[1].isdigit():
        raise ValueError("is an IP address, not a domain")
    return domain


def parse_address(text: str) -> tuple[str, str]:
    """`text` as an email address: (the whole address, its domain), both lowercased, or
    ValueError naming what is wrong with it."""
    if not text.isascii():
        raise ValueError("is not ASCII")
    if text.count("@") != 1:
        raise ValueError(f"has {text.count('@')} @ signs, not one")
    local, _, domain = text.partition("@")
    if len(local) > LOCAL_MAX or not LOCAL_PART.fullmatch(local):
        raise ValueError("has a local part that is not a plain, unquoted dot-atom")
    try:
        domain = dns_name(domain)
    except ValueError as exc:
        raise ValueError(f"has a domain that {exc}") from exc
    address = f"{local.lower()}@{domain}"
    if len(address) > ADDRESS_MAX:
        raise ValueError(f"is {len(address)} characters, over the {ADDRESS_MAX} an address may have")
    return address, domain


def _entries(name: str, raw: str) -> list[str]:
    if not raw.isascii():
        raise ValueError(f"{name} is not ASCII")
    items = [item for item in re.split(r"[\s,]+", raw) if item]
    if not items:
        raise ValueError(f"{name} is set but lists nothing. Unset it for a public relay, or list what it admits")
    return items


def parse_domains(raw: str) -> frozenset[str]:
    """ALLOWED_EMAIL_DOMAINS: domains separated by commas or whitespace, or ValueError."""
    domains = set()
    for item in _entries(DOMAINS_ENV, raw):
        try:
            domains.add(dns_name(item))
        except ValueError as exc:
            raise ValueError(f"{DOMAINS_ENV}: {item!r} {exc}. List bare domains such as example.com, with no "
                             "@, *. or trailing dot. A listed domain admits that domain alone, not its "
                             "subdomains") from exc
    return frozenset(domains)


def parse_addresses(raw: str) -> frozenset[str]:
    """ALLOWED_EMAILS: addresses separated by commas or whitespace, or ValueError."""
    addresses = set()
    for item in _entries(EMAILS_ENV, raw):
        try:
            addresses.add(parse_address(item)[0])
        except ValueError as exc:
            raise ValueError(f"{EMAILS_ENV}: {item!r} {exc}. List whole addresses such as "
                             "person@example.com") from exc
    return frozenset(addresses)


class NotAdmitted(ApiError):
    """A person this private gateway does not admit. `code` says why: email_missing,
    email_unverified, email_malformed, not_admitted or sign_in_required."""

    def __init__(self, code: str, message: str):
        super().__init__(code, message, status=403)


@dataclass(frozen=True)
class Admission:
    domains: frozenset[str] = frozenset()
    addresses: frozenset[str] = frozenset()

    def __repr__(self) -> str:
        return f"Admission(domains={len(self.domains)}, addresses={len(self.addresses)})"

    @property
    def restricted(self) -> bool:
        """Private: only listed addresses and domains are admitted. Otherwise the gateway is
        public, and its callers do not ask `admit` at all."""
        return bool(self.domains or self.addresses)

    def admit(self, email: str | None, *, verified: bool) -> str:
        """The address `email`, lowercased, if this gateway admits it. Otherwise NotAdmitted,
        whose message can be shown to the person. `verified` is the provider's
        `email_verified` from the same token as `email`. Ask this only of a restricted
        gateway: an unrestricted one lists nothing, so this would refuse everyone."""
        if not email:
            raise NotAdmitted("email_missing", "This relay is private. Your sign-in carried no email address, "
                              "so it cannot be admitted. The provider must release the email scope.")
        if verified is not True:
            raise NotAdmitted("email_unverified", "This relay is private and admits verified email addresses "
                              "only. Your sign-in provider has not verified yours. Verify it there, then sign "
                              "in again.")
        try:
            address, domain = parse_address(email)
        except ValueError as exc:
            raise NotAdmitted("email_malformed", f"This relay is private. The email address of your sign-in {exc}, "
                              "so it is not admitted.") from exc
        if address in self.addresses or domain in self.domains:
            return address
        raise NotAdmitted("not_admitted", f"This relay is private, and it does not admit addresses at {domain}.")

    def same_address(self, admitted: str, recorded: str | None) -> bool:
        """Whether `recorded` (an account's stored email) is the address `admitted`."""
        if recorded is None:
            return False
        try:
            return parse_address(recorded)[0] == admitted
        except ValueError:
            return False


# Neither list set: anyone the provider signs in gets an account.
PUBLIC = Admission()
