"""repository-kms-key-alias-is-stored-as-the-key-arn-it-named-at-create."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-kms-key-alias-is-stored-as-the-key-arn-it-named-at-create"
GROUP = "encryption"
SERVICES = ["ecr", "kms"]

_GRANT_BUDGET_S = 240.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_key(ctx, kms, purpose: str) -> tuple[str, str]:
    """A key of this check's own, scheduled for deletion at the end."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc ecr alias {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    def _retire(kid=meta["KeyId"]) -> None:
        # The key outlives every repository that used it: ECR retires its grants first.
        _await_no_ecr_grants(kms, kid, 50.0)
        kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)

    ctx.on_cleanup(_teardown(_retire, "NotFoundException"))
    return meta["KeyId"], meta["Arn"]


def _gone(ecr, repo: str) -> bool:
    try:
        ecr.describe_repositories(repositoryNames=[repo])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return True
        raise
    return False


def _drop_repo(ecr, repo: str) -> None:
    """Delete the repository and wait until it no longer describes."""
    ecr.delete_repository(repositoryName=repo, force=True)
    deadline = time.monotonic() + 60
    while not _gone(ecr, repo):
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {repo!r} still described 60 s after its delete")
        time.sleep(2)


def _ecr_grants(kms, key_id: str) -> list[dict]:
    grants = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        grants.extend(g for g in page["Grants"] if "ecr" in g["GranteePrincipal"].lower())
    return grants


def _await_no_ecr_grants(kms, key_id: str, budget_s: float) -> None:
    """Poll until ECR has retired every grant it took on the key."""
    deadline = time.monotonic() + budget_s
    while True:
        remaining = _ecr_grants(kms, key_id)
        if not remaining:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(remaining)} ECR grant(s) still on the key {budget_s:.0f} s after the "
                f"repository was deleted"
            )
        time.sleep(2)


def _create_repo(ctx, ecr, repo: str, kms_key: str) -> dict:
    created = ecr.create_repository(
        repositoryName=repo,
        encryptionConfiguration={"encryptionType": "KMS", "kmsKey": kms_key},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: _drop_repo(ecr, repo), "RepositoryNotFoundException"))
    return created


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repository created with a KMS alias stores the ARN of the key the alias named then:
    re-pointing the alias moves later repositories to the new key and leaves the first one put.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/encryption-at-rest.html
    """
    ecr = ctx.client("ecr")
    kms = ctx.client("kms")

    first_id, first_arn = _new_key(ctx, kms, "first")
    second_id, second_arn = _new_key(ctx, kms, "second")
    alias = f"alias/{ctx.unique_name('sim2real-xsvc-ecr-')}"
    kms.create_alias(AliasName=alias, TargetKeyId=first_id)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    early = ctx.unique_name("sim2real-xsvc-alias-a-").lower()
    created = _create_repo(ctx, ecr, early, alias)
    assert created["encryptionConfiguration"] == {"encryptionType": "KMS", "kmsKey": first_arn}, (
        f"a repository created with alias {alias!r} reports {created['encryptionConfiguration']!r}"
        f", expected the KMS type and the key ARN {first_arn!r}"
    )

    by_id = ctx.unique_name("sim2real-xsvc-alias-i-").lower()
    created_by_id = _create_repo(ctx, ecr, by_id, second_id)
    assert created_by_id["encryptionConfiguration"]["kmsKey"] == second_arn, (
        f"a repository created with the bare key id reports "
        f"{created_by_id['encryptionConfiguration']!r}, expected the key ARN {second_arn!r}"
    )

    kms.update_alias(AliasName=alias, TargetKeyId=second_id)
    deadline = time.monotonic() + 60
    while kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"] != second_arn:
        if time.monotonic() > deadline:
            raise AssertionError(f"alias {alias!r} still resolves to the first key after 60 s")
        time.sleep(2)

    late = ctx.unique_name("sim2real-xsvc-alias-b-").lower()
    created_late = _create_repo(ctx, ecr, late, alias)
    assert created_late["encryptionConfiguration"]["kmsKey"] == second_arn, (
        f"after the alias moved, a new repository reports "
        f"{created_late['encryptionConfiguration']!r}, expected the key ARN {second_arn!r}"
    )

    described = {
        r["repositoryName"]: r["encryptionConfiguration"]
        for r in ecr.describe_repositories(repositoryNames=[early, by_id, late])["repositories"]
    }
    expected = {
        early: {"encryptionType": "KMS", "kmsKey": first_arn},
        by_id: {"encryptionType": "KMS", "kmsKey": second_arn},
        late: {"encryptionType": "KMS", "kmsKey": second_arn},
    }
    assert described == expected, (
        f"DescribeRepositories reports {described!r}; the first repository must keep the key its "
        f"alias named at create, expected {expected!r}"
    )

    first_grants = _ecr_grants(kms, first_id)
    assert first_grants, (
        "the key the alias named when the first repository was created holds no ECR grant"
    )
    assert {g["KeyId"] for g in first_grants} == {first_arn}, (
        f"grants listed on the first key name {sorted({g['KeyId'] for g in first_grants})!r}"
    )

    _drop_repo(ecr, early)
    _await_no_ecr_grants(kms, first_id, _GRANT_BUDGET_S)
    assert _ecr_grants(kms, second_id), (
        "deleting the first repository also retired the grants the other key holds for the two "
        "repositories still using it"
    )
    _drop_repo(ecr, by_id)
    _drop_repo(ecr, late)
    _await_no_ecr_grants(kms, second_id, _GRANT_BUDGET_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
