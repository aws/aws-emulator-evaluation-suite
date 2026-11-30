"""The declaration tags a fidelity test carries, and their parsers."""

import re

#: The tag of an artifact that needs the caller to manage an all-features organization.
PHASE_ORG = "phase:org"
#: A public hosted zone delegated to the account, and an SES identity on its domain.
REQUIRES_DNS_BASELINE = "requires:dns-baseline"
#: ``requires:trusted-access:<service principal>``: the organization trusts that principal.
TRUSTED_ACCESS_TAG = "requires:trusted-access:"
#: ``resource:account-singleton:<name>``: the artifact changes, then restores, that account state.
ACCOUNT_SINGLETON_TAG = "resource:account-singleton:"
_PRINCIPAL = r"[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*\.amazonaws\.com"
_SINGLETON = r"[a-z0-9][a-z0-9-]*"
_PRINCIPAL_RE = re.compile(_PRINCIPAL)
_SINGLETON_RE = re.compile(_SINGLETON)


def _tag_values(tags, prefix: str, pattern: re.Pattern, what: str) -> tuple[str, ...]:
    """The sorted, distinct values after ``prefix``; one that misses ``pattern`` raises."""
    values = {t.removeprefix(prefix) for t in tags if t.startswith(prefix)}
    bad = sorted(v for v in values if not pattern.fullmatch(v))
    if bad:
        raise ValueError(f"{prefix}<{what}> tag(s) with an invalid {what}: {bad}")
    return tuple(sorted(values))


def trusted_access_principals(tags) -> tuple[str, ...]:
    """The service principals ``requires:trusted-access:`` tags name; a malformed one raises."""
    return _tag_values(tags, TRUSTED_ACCESS_TAG, _PRINCIPAL_RE, "service principal")


def account_singletons(tags) -> tuple[str, ...]:
    """The names ``resource:account-singleton:`` tags hold (lowercase kebab); others raise."""
    return _tag_values(tags, ACCOUNT_SINGLETON_TAG, _SINGLETON_RE, "name")
