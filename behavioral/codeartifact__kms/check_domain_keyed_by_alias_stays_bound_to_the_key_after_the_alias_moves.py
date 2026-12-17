"""domain-keyed-by-alias-stays-bound-to-the-key-after-the-alias-moves."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-keyed-by-alias-stays-bound-to-the-key-after-the-alias-moves"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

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


def _wait_domain_gone(ca, name: str, budget_s: float = 90.0) -> None:
    """Poll DescribeDomain until it answers not-found."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still described {budget_s}s after its delete")
        time.sleep(2)


def _drop_domain(ca, name: str) -> None:
    _teardown(lambda: ca.delete_domain(domain=name), "ResourceNotFoundException")()
    _wait_domain_gone(ca, name)


def _new_key(ctx, kms, purpose: str) -> tuple:
    """A symmetric key of the check's own, scheduled for deletion at the end."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc {purpose}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    assert re.fullmatch(_UUID, key_id), f"CreateKey returned a KeyId of unexpected shape: {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", meta["Arn"]), (
        f"CreateKey returned an ARN of unexpected shape: {meta['Arn']!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))
    return key_id, meta["Arn"]


def _summary_key(ca, name: str):
    """The encryptionKey ListDomains reports for ``name``, or None when it is not listed."""
    for page in ca.get_paginator("list_domains").paginate():
        for summary in page["domains"]:
            if summary["name"] == name:
                return summary.get("encryptionKey")
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain created through a key alias is bound to the key the alias named then: it reports
    that key's ARN, keeps it after the alias moves to another key, and its repository belongs
    to the calling account.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-overview.html
    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/create-repo.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    caller = ctx.client("sts").get_caller_identity()["Account"]
    assert caller == ctx.account, f"the caller's account {caller!r} is not the run's account"

    first_id, first_arn = _new_key(ctx, kms, "first domain key")
    second_id, second_arn = _new_key(ctx, kms, "second key the alias moves to")
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-ca-")
    kms.create_alias(AliasName=alias, TargetKeyId=first_id)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    domain = ctx.unique_name("sim2real-xsvc-alias-").lower()
    created = ca.create_domain(
        domain=domain, encryptionKey=alias, tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", created["arn"]
    ), f"CreateDomain returned a domain ARN of unexpected shape: {created['arn']!r}"
    assert created["encryptionKey"] == first_arn, (
        f"a domain created through {alias!r} reported encryptionKey {created['encryptionKey']!r}, "
        f"expected the ARN of the key the alias named {first_arn!r}"
    )
    assert created["owner"] == caller, f"domain owner was {created['owner']!r}, expected the caller's"

    kms.update_alias(AliasName=alias, TargetKeyId=second_id)
    deadline = time.monotonic() + 90.0
    while True:
        moved = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
        if moved == second_arn:
            break
        assert time.monotonic() < deadline, (
            f"90s after UpdateAlias the alias still resolved to the first key: {moved == first_arn!r}"
        )
        time.sleep(2)

    described = ca.describe_domain(domain=domain)["domain"]
    assert described["encryptionKey"] == first_arn, (
        f"after the alias moved, DescribeDomain reported {described['encryptionKey']!r}; "
        f"the domain must keep the key it was created with {first_arn!r}"
    )
    listed = _summary_key(ca, domain)
    assert listed == first_arn, f"ListDomains reported encryptionKey {listed!r}, expected {first_arn!r}"

    repo = ctx.unique_name("sim2real-xsvc-repo-")
    made = ca.create_repository(
        domain=domain, repository=repo, tags=[{"key": "sim2real", "value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{caller}:repository/{domain}/{repo}", made["arn"]
    ), f"CreateRepository returned an ARN of unexpected shape: {made['arn']!r}"
    assert (made["administratorAccount"], made["domainOwner"]) == (caller, caller), (
        "the new repository's administratorAccount and domainOwner were not both the caller's "
        f"account: {made['administratorAccount'] == caller!r}, {made['domainOwner'] == caller!r}"
    )

    owned = set()
    for page in ca.get_paginator("list_repositories_in_domain").paginate(
        domain=domain, administratorAccount=caller
    ):
        owned.update(r["name"] for r in page["repositories"])
    assert owned == {repo}, f"repositories administered by the caller in the domain: {sorted(owned)!r}"

    deadline = time.monotonic() + 90.0
    while True:
        counted = ca.describe_domain(domain=domain)["domain"]
        if counted["repositoryCount"] == 1 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (counted["repositoryCount"], counted["encryptionKey"]) == (1, first_arn), (
        f"after one repository the domain reported repositoryCount={counted['repositoryCount']!r}, "
        f"encryptionKey={counted['encryptionKey']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
