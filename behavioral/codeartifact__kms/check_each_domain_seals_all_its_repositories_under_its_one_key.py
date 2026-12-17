"""each-domain-seals-all-its-repositories-under-its-one-key."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "each-domain-seals-all-its-repositories-under-its-one-key"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DOMAIN_CONTEXT = "aws:codeartifact:domain"


def _ignoring(codes, undo):
    """Cleanup that runs ``undo`` and lets only the resource's own not-found codes pass."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; a schedule already in place counts once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _drop_domain(ca, name: str, budget_s: float = 120.0) -> None:
    """Delete the domain and read until it is gone, so its key outlives every use of it."""
    try:
        ca.delete_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still describes {budget_s}s after its delete")
        time.sleep(2)


def _domains_granted(kms, key_id: str) -> list:
    """The domain ARN each grant on the key is constrained to, one entry per grant."""
    seen = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for grant in page["Grants"]:
            subset = (grant.get("Constraints") or {}).get("EncryptionContextSubset") or {}
            seen.append(subset.get(_DOMAIN_CONTEXT))
    return seen


def _settled_grants(kms, key_id: str, budget_s: float = 90.0) -> list:
    """Poll the key's grants until at least one is listed and two reads in a row agree."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        now = sorted(map(str, _domains_granted(kms, key_id)))
        if now and now == last:
            return now
        last = now
        if time.monotonic() > deadline:
            raise AssertionError(f"grants on the key never settled in {budget_s}s; last read {now!r}")
        time.sleep(2)


def _domain_counting(ca, name: str, count: int, budget_s: float = 60.0) -> dict:
    """Read DescribeDomain until it reports ``count`` repositories."""
    deadline = time.monotonic() + budget_s
    while True:
        held = ca.describe_domain(domain=name)["domain"]
        if held["repositoryCount"] == count:
            return held
        if time.monotonic() > deadline:
            raise AssertionError(
                f"domain {name} reports {held['repositoryCount']!r} repositories, expected {count}")
        time.sleep(2)


def _own_key(ctx, kms, purpose: str) -> str:
    """A symmetric key of the check's own; returns its ARN after checking its shape."""
    meta = kms.create_key(Description=f"sim2real-xsvc {purpose}",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_id, arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey answered a KeyId shaped {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", arn), (
        f"CreateKey answered an ARN shaped {arn!r}"
    )
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    return arn


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A domain encrypts every repository's assets under its one key: two repositories add no
    grant beyond the domain's single one, and a second domain's key holds only its own grant.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/security-encryption.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    first = ctx.unique_name("sim2real-xsvc-one-").lower()
    second = ctx.unique_name("sim2real-xsvc-two-").lower()

    first_key = _own_key(ctx, kms, "key of the first codeartifact domain")
    second_key = _own_key(ctx, kms, "key of the second codeartifact domain")

    arns = {}
    for name, key in ((first, first_key), (second, second_key)):
        made = ca.create_domain(domain=name, encryptionKey=key,
                                tags=[{"key": "sim2real", "value": CHECK}])["domain"]
        ctx.on_cleanup(lambda n=name: _drop_domain(ca, n))
        assert re.fullmatch(rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{name}",
                            made["arn"]), f"CreateDomain answered an ARN shaped {made['arn']!r}"
        assert made["encryptionKey"] == key, (
            f"domain {name} reports key {made['encryptionKey']!r}, expected the one it was given"
        )
        arns[name] = made["arn"]

    payloads = {}
    for name, repos in ((first, ("alpha", "beta")), (second, ("gamma",))):
        for label in repos:
            repo = ctx.unique_name(f"sim2real-xsvc-{label}-")
            ca.create_repository(domain=name, repository=repo, tags=[{"key": "sim2real", "value": CHECK}])
            ctx.on_cleanup(_ignoring(("ResourceNotFoundException",),
                                     lambda n=name, r=repo: ca.delete_repository(domain=n, repository=r)))
            body = f"{label} asset under the key of {name}\n".encode()
            ca.publish_package_version(
                domain=name, repository=repo, format="generic", namespace="sim2real", package=label,
                packageVersion="1.0.0", assetContent=body, assetName=f"{label}.txt",
                assetSHA256=hashlib.sha256(body).hexdigest())
            payloads[(name, repo, label)] = body

    for (name, repo, label), body in payloads.items():
        read = ca.get_package_version_asset(
            domain=name, repository=repo, format="generic", namespace="sim2real", package=label,
            packageVersion="1.0.0", asset=f"{label}.txt")["asset"].read()
        assert read == body, f"{label} in {name} read back as {read!r}, expected {body!r}"

    for name, key, count in ((first, first_key, 2), (second, second_key, 1)):
        held = _domain_counting(ca, name, count)
        assert held["encryptionKey"] == key, (
            f"domain {name} reports key {held['encryptionKey']!r} once its repositories hold "
            "assets, expected the key it was created with"
        )

    first_grants = _settled_grants(kms, first_key)
    assert first_grants == [arns[first]], (
        f"the first domain's key holds grants for {first_grants!r}; expected exactly one, for "
        "that domain, however many of its repositories hold assets"
    )
    second_grants = _settled_grants(kms, second_key)
    assert second_grants == [arns[second]], (
        f"the second domain's key holds grants for {second_grants!r}; expected exactly one, for "
        "that domain alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
