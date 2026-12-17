"""customer-key-domain-grant-is-scoped-to-the-domain-and-retired-on-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-key-domain-grant-is-scoped-to-the-domain-and-retired-on-delete"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion at the shortest window, accepting only a confirmed pending state."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _drop_domain(ca, name: str) -> None:
    """Delete the domain, then read until it is gone so the key outlives every use of it."""
    try:
        ca.delete_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name!r} still described 40s after its delete")
        time.sleep(2)


def _grants(kms, key_id: str) -> list:
    out, marker = [], None
    while True:
        kwargs = {"KeyId": key_id}
        if marker:
            kwargs["Marker"] = marker
        page = kms.list_grants(**kwargs)
        out.extend(page.get("Grants", []))
        if not page.get("Truncated"):
            return out
        marker = page["NextMarker"]


def _poll(read, settled, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain on a customer managed key gives CodeArtifact one grant on the key, scoped by
    encryption context to that domain, and deleting the domain retires the grant.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    key = kms.create_key(Description=f"sim2real-{CHECK}", Tags=tag)["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))

    before = _grants(kms, key_id)
    assert before == [], f"a key fresh from CreateKey already lists grants: {before!r}"

    domain = ctx.unique_name("sim2real-xsvc-")
    created = ca.create_domain(
        domain=domain, encryptionKey=key["Arn"], tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    ctx.on_cleanup(lambda d=domain: _drop_domain(ca, d))
    assert created["encryptionKey"] == key["Arn"], (
        f"domain reports encryptionKey {created['encryptionKey']!r}, not the key it was given"
    )

    grants = _poll(lambda: _grants(kms, key_id), lambda g: len(g) > 0, "ListGrants on the key")
    assert len(grants) == 1, f"expected one grant for one domain, got {len(grants)}: {grants!r}"
    grant = grants[0]
    service = f"codeartifact.{ctx.region}.amazonaws.com"
    assert grant["GranteePrincipal"] == service, (
        f"grant is held by {grant['GranteePrincipal']!r}, expected the service principal {service!r}"
    )
    assert grant.get("RetiringPrincipal") == service, (
        f"grant's retiring principal is {grant.get('RetiringPrincipal')!r}, expected {service!r}"
    )
    want_ops = {"Decrypt", "Encrypt", "GenerateDataKey", "ReEncryptTo", "RetireGrant"}
    assert set(grant["Operations"]) == want_ops, (
        f"grant allows {sorted(grant['Operations'])!r}, expected {sorted(want_ops)!r}"
    )
    described = ca.describe_domain(domain=domain)["domain"]
    domain_arn = f"arn:aws:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}"
    assert described["arn"] == domain_arn, (
        f"DescribeDomain reports arn {described['arn']!r}, expected {domain_arn!r}"
    )
    want_ctx = {"aws:codeartifact:domain": domain_arn}
    got_ctx = grant.get("Constraints", {}).get("EncryptionContextSubset")
    assert got_ctx == want_ctx, (
        f"grant's encryption-context constraint is {got_ctx!r}, expected it scoped to {want_ctx!r}"
    )
    assert described["encryptionKey"] == key["Arn"], (
        f"DescribeDomain reports encryptionKey {described['encryptionKey']!r}, not the given key"
    )

    _drop_domain(ca, domain)
    after = _poll(lambda: _grants(kms, key_id), lambda g: g == [], "grant retirement", 120.0)
    assert after == [], f"the key still lists grants after its domain was deleted: {after!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
