"""create-repository-with-kms-dsse-encryption-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-kms-dsse-encryption-rejected"
GROUP = "encryption"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` fails with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository refuses dual-layer KMS_DSSE encryption with KmsException and creates no
    repository, while the same request with single-layer KMS encryption succeeds.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/encryption-at-rest.html
    """
    ecr = ctx.client("ecr")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    control = ctx.unique_name("sim2real-dsse-ok-").lower()
    refused = ctx.unique_name("sim2real-dsse-no-").lower()

    made = ecr.create_repository(
        repositoryName=control, tags=labels, encryptionConfiguration={"encryptionType": "KMS"}
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=control, force=True),
        "RepositoryNotFoundException",
    ))
    kms_config = made["encryptionConfiguration"]
    assert kms_config["encryptionType"] == "KMS", f"control repository config: {kms_config!r}"
    key_arn = (
        rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    )
    assert re.fullmatch(key_arn, kms_config.get("kmsKey", "")), (
        f"a KMS repository naming no key should report a key ARN in its Region: {kms_config!r}"
    )

    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=refused, force=True),
        "RepositoryNotFoundException",
    ))
    got = _refused(lambda: ecr.create_repository(
        repositoryName=refused, tags=labels, encryptionConfiguration={"encryptionType": "KMS_DSSE"}
    ))
    expected = (
        "KmsException",
        "The Amazon ECR action failed due to a KMS exception: Invalid repository encryption type.",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    absent = _refused(lambda: ecr.describe_repositories(repositoryNames=[refused]))
    want_absent = (
        "RepositoryNotFoundException",
        f"The repository with name '{refused}' does not exist in the registry with id "
        f"'{ctx.account}'",
    )
    assert absent == want_absent, f"the refused repository must not exist: {absent!r}"

    listed = ecr.describe_repositories(repositoryNames=[control])["repositories"]
    names = [r["repositoryName"] for r in listed]
    assert names == [control], f"the control repository should still describe, got {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
