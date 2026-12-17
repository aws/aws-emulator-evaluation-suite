"""customer-key-domain-reports-key-arn-and-holds-a-domain-scoped-grant."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-key-domain-reports-key-arn-and-holds-a-domain-scoped-grant"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

_GRANT_OPS = {"Decrypt", "Encrypt", "GenerateDataKey", "ReEncryptTo", "RetireGrant"}
_CONTEXT_KEY = "aws:codeartifact:domain"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 90.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _domain_gone(ca, name: str) -> bool:
    try:
        ca.describe_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_domain(ca, name: str) -> None:
    """Delete the domain and wait until it no longer describes, so its key outlives it."""
    _teardown(lambda: ca.delete_domain(domain=name), "ResourceNotFoundException")()
    _poll(lambda: _domain_gone(ca, name), bool, f"domain {name} deletion")


def _grants_for(kms, key_id: str, domain_arn: str) -> list:
    """The key's grants whose encryption-context constraint names ``domain_arn``."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for grant in page["Grants"]:
            subset = (grant.get("Constraints") or {}).get("EncryptionContextSubset") or {}
            if subset.get(_CONTEXT_KEY) == domain_arn:
                found.append(grant)
    return found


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
    """A domain created with a customer key id reports that key's ARN, starts empty, and gives
    CodeArtifact one KMS grant scoped to the domain; an asset round-trips byte-exact and the
    grant is retired once the domain is deleted.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/security-encryption.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-cmk-").lower()
    repo = ctx.unique_name("sim2real-xsvc-repo-")

    key = kms.create_key(
        Description="sim2real-xsvc codeartifact domain key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    assert re.fullmatch(_UUID, key_id), f"CreateKey returned a KeyId of unexpected shape: {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    created = ca.create_domain(
        domain=domain, encryptionKey=key_id, tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    domain_arn = created["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", domain_arn
    ), f"CreateDomain returned an ARN of unexpected shape: {domain_arn!r}"
    assert created["encryptionKey"] == key_arn, (
        f"a domain created with a key id reported encryptionKey {created['encryptionKey']!r}, "
        f"expected the ARN KMS gave that key {key_arn!r}"
    )
    assert created["status"] == "Active", f"new domain status was {created['status']!r}"
    assert (created["repositoryCount"], created["assetSizeBytes"]) == (0, 0), (
        f"new domain counts were repositoryCount={created['repositoryCount']!r}, "
        f"assetSizeBytes={created['assetSizeBytes']!r}; expected 0 and 0"
    )

    described = ca.describe_domain(domain=domain)["domain"]
    assert described["encryptionKey"] == key_arn, (
        f"DescribeDomain reported encryptionKey {described['encryptionKey']!r}, expected {key_arn!r}"
    )

    grants = _poll(lambda: _grants_for(kms, key_id, domain_arn), bool, "a grant naming the domain")
    assert len(grants) == 1, f"expected one grant scoped to the domain, KMS listed {len(grants)}"
    grant = grants[0]
    principal = f"codeartifact.{ctx.region}.amazonaws.com"
    assert grant["GranteePrincipal"] == principal, (
        f"grant grantee was {grant['GranteePrincipal']!r}, expected the service principal {principal!r}"
    )
    assert grant.get("RetiringPrincipal") == principal, (
        f"grant retiring principal was {grant.get('RetiringPrincipal')!r}, expected {principal!r}"
    )
    assert set(grant["Operations"]) == _GRANT_OPS, (
        f"grant operations were {sorted(grant['Operations'])!r}, expected {sorted(_GRANT_OPS)!r}"
    )

    ca.create_repository(domain=domain, repository=repo, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    payload = f"asset sealed under the domain key for {domain}\n".encode()
    package = dict(format="generic", namespace="sim2real", package="sealed")
    ca.publish_package_version(
        domain=domain, repository=repo, packageVersion="1.0.0", assetContent=payload,
        assetName="sealed.txt", assetSHA256=hashlib.sha256(payload).hexdigest(), **package)
    fetched = ca.get_package_version_asset(
        domain=domain, repository=repo, packageVersion="1.0.0", asset="sealed.txt", **package)
    body = fetched["asset"].read()
    assert body == payload, f"asset read back as {body!r}, expected the {len(payload)} bytes published"

    grown = _poll(
        lambda: ca.describe_domain(domain=domain)["domain"],
        lambda d: d["repositoryCount"] == 1,
        "domain repositoryCount reaching 1",
    )
    assert grown["encryptionKey"] == key_arn, (
        f"the key changed after publishing: {grown['encryptionKey']!r}, expected {key_arn!r}"
    )

    ca.delete_repository(domain=domain, repository=repo)
    ca.delete_domain(domain=domain)
    _poll(lambda: _domain_gone(ca, domain), bool, "the deleted domain to stop describing")
    _poll(lambda: _grants_for(kms, key_id, domain_arn), lambda g: g == [],
          "the domain's grant to be retired", budget_s=180.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
