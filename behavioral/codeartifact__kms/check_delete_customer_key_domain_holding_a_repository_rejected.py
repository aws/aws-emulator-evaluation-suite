"""delete-customer-key-domain-holding-a-repository-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-customer-key-domain-holding-a-repository-rejected"
GROUP = "domain-deletion"
SERVICES = ["codeartifact", "kms"]

_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """The ``(code, message)`` that ``call`` fails with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_for(read, done, what: str, budget_s: float = 90.0):
    """Read until ``done(value)`` holds and return that value; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _domain_absent(ca, domain: str) -> bool:
    try:
        ca.describe_domain(domain=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_domain(ca, domain: str) -> None:
    """Delete ``domain`` and wait until it no longer describes, so the key outlives it."""
    _teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()
    _wait_for(lambda: _domain_absent(ca, domain), bool, f"domain {domain!r} to stop describing")


def _service_grants(kms, key_id: str, principal: str) -> list:
    """The key's grants whose grantee is ``principal``, over every page."""
    return [
        g
        for page in kms.get_paginator("list_grants").paginate(KeyId=key_id)
        for g in page["Grants"]
        if g["GranteePrincipal"] == principal
    ]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """While CodeArtifact can use a domain's customer key, DeleteDomain on a domain still holding a
    repository fails with ConflictException: the domain, its KMS grant and its stored asset stay;
    once the repository is deleted the same call deletes the domain and the grant is retired.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/delete-domain.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-held-").lower()
    repo = ctx.unique_name("sim2real-xsvc-keep-")
    service = f"codeartifact.{ctx.region}.amazonaws.com"

    made = kms.create_key(
        Description="sim2real-xsvc key for a domain that is not yet empty",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = made["KeyId"], made["Arn"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a key UUID"
    assert key_arn == f"arn:{key_arn.split(':')[1]}:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    ca.create_domain(domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    content = f"kept while {repo} still lives in {domain}\n".encode()
    coords = dict(format="generic", namespace="sim2real", package="held", packageVersion="2.0.0")
    ca.publish_package_version(
        domain=domain, repository=repo, assetContent=content, assetName="held.txt",
        assetSHA256=hashlib.sha256(content).hexdigest(), **coords)
    grants = _wait_for(lambda: _service_grants(kms, key_id, service), lambda g: len(g) == 1,
                       "one CodeArtifact grant on the domain key")
    grant_id = grants[0]["GrantId"]

    got = _refused(lambda: ca.delete_domain(domain=domain))
    assert got == ("ConflictException", "Domain must contain 0 repositories before deletion"), (
        f"DeleteDomain on a domain holding a repository answered {got!r}"
    )

    kept = ca.describe_domain(domain=domain)["domain"]
    assert (kept["status"], kept["encryptionKey"], kept["repositoryCount"]) == ("Active", key_arn, 1), (
        f"after the refused delete the domain reads status={kept['status']!r}, "
        f"encryptionKey={kept['encryptionKey']!r}, repositoryCount={kept['repositoryCount']!r}"
    )
    body = ca.get_package_version_asset(
        domain=domain, repository=repo, asset="held.txt", **coords)["asset"].read()
    assert body == content, f"the asset read back as {body!r} after the refused delete"
    still = [g["GrantId"] for g in _service_grants(kms, key_id, service)]
    assert still == [grant_id], f"after the refused delete the key's CodeArtifact grants are {still!r}"

    ca.delete_repository(domain=domain, repository=repo)
    removed = ca.delete_domain(domain=domain)["domain"]
    assert (removed["name"], removed["encryptionKey"]) == (domain, key_arn), (
        f"DeleteDomain returned name {removed['name']!r}, encryptionKey {removed['encryptionKey']!r}"
    )
    _wait_for(lambda: _domain_absent(ca, domain), bool, f"domain {domain!r} to stop describing")
    _wait_for(lambda: _service_grants(kms, key_id, service), lambda g: g == [],
              "the deleted domain's grant to be retired", budget_s=180.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
