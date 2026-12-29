"""apikey-value-hides-its-token-domains."""
from __future__ import annotations

import base64
import binascii
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apikey-value-hides-its-token-domains"
GROUP = "representation"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GONE = "WAFNonexistentItemException"
# Slack for clock skew between this host and AWS when bounding a creation time.
_SKEW = timedelta(minutes=5)


def _readable_forms(key: str) -> list[bytes]:
    """The key's bytes and every standard or URL-safe base64 reading of it and of its segments."""
    pieces = {key, *re.split(r"[^A-Za-z0-9+/=_-]+", key)}
    forms = [key.encode()]
    for piece in filter(None, pieces):
        padded = piece.rstrip("=") + "=" * (-len(piece.rstrip("=")) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                forms.append(decode(padded))
            except (binascii.Error, ValueError):
                continue
    return forms


def _listed_domains(waf, key: str, budget_s: float) -> list[str]:
    """TokenDomains of ``key``'s ListAPIKeys summary, re-reading every page until it shows."""
    deadline = time.monotonic() + budget_s
    marker = None
    while True:
        page = waf.list_api_keys(Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        for summary in page["APIKeySummaries"]:
            if summary["APIKey"] == key:
                return summary["TokenDomains"]
        marker = page.get("NextMarker")
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAPIKeys did not list the key CreateAPIKey returned in {budget_s}s")
        if not marker:
            time.sleep(1.0)


def _delete_key(waf, key: str) -> None:
    try:
        waf.delete_api_key(Scope=_SCOPE, APIKey=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAPIKey returns its key encrypted: neither the key nor any base64 reading of it holds
    the token domain, yet GetDecryptedAPIKey and ListAPIKeys recover each key's own domain.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateAPIKey.html
    """
    waf = ctx.client("wafv2")
    stem = ctx.unique_name("sim2real-akhide-").lower().replace("_", "-")
    domains = {"first": f"{stem}.example.com", "second": f"alt-{stem}.example.org"}
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 4))

    started = datetime.now(timezone.utc)
    keys = {}
    for label, domain in domains.items():
        key = waf.create_api_key(Scope=_SCOPE, TokenDomains=[domain])["APIKey"]
        ctx.on_cleanup(lambda k=key: _delete_key(waf, k))
        assert isinstance(key, str) and 1 <= len(key) <= 2048 and not re.search(r"\s", key), (
            f"CreateAPIKey answered a {type(key).__name__} of length {len(key) if isinstance(key, str) else 0}"
        )
        keys[label] = key

    assert keys["first"] != keys["second"], "two different token domains were given one API key"

    for label, key in keys.items():
        for secret in (domains[label], stem):
            leaked = [form for form in _readable_forms(key) if secret.encode() in form.lower()]
            assert not leaked, (
                f"the {label} API key exposes {secret!r} in {len(leaked)} plain or base64 reading(s)"
            )
        decrypted = waf.get_decrypted_api_key(Scope=_SCOPE, APIKey=key)
        assert decrypted["TokenDomains"] == [domains[label]], (
            f"the {label} key decrypts to {decrypted['TokenDomains']!r}, not [{domains[label]!r}]"
        )
        created = decrypted.get("CreationTimestamp")
        assert isinstance(created, datetime) and created.tzinfo is not None, (
            f"GetDecryptedAPIKey for the {label} key carries CreationTimestamp {type(created).__name__}"
        )
        now = datetime.now(timezone.utc)
        assert started - _SKEW <= created <= now + _SKEW, (
            f"the {label} key was created at {created.isoformat()}, outside this run "
            f"({started.isoformat()} to {now.isoformat()})"
        )
        listed = _listed_domains(waf, key, budget)
        assert listed == [domains[label]], (
            f"ListAPIKeys shows the {label} key for {listed!r}, not [{domains[label]!r}]"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
