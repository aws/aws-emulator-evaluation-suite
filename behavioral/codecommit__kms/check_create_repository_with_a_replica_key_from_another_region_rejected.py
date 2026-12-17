"""create-repository-with-a-replica-key-from-another-region-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-a-replica-key-from-another-region-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]


def _drop_repository(cc, name: str) -> None:
    """Delete a repository and wait until it reads as gone, so its key outlives it."""
    try:
        cc.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name} still readable 60 s after DeleteRepository")
        time.sleep(2)


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _wait_enabled(kms, key_id: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
        if meta["KeyState"] == "Enabled":
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(
                f"key {key_id} is {meta['KeyState']!r} after {budget_s:.0f} s, expected 'Enabled'"
            )
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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
    """A repository's customer managed key must live in the repository's Region: the replica of a
    multi-Region key in another Region is refused, while its primary in this Region is accepted.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    # Region-pinned: the replica needs a Region other than the run's own.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms_far = ctx.client("kms", region=replica_region)

    primary = kms.create_key(
        MultiRegion=True,
        Description=ctx.unique_name("sim2real-xsvc-ccregion-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-key-region"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=primary["KeyId"]: _retire_key(kms, k))
    replica = kms.replicate_key(
        KeyId=primary["KeyId"], ReplicaRegion=replica_region,
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-key-region"}],
    )["ReplicaKeyMetadata"]
    ctx.on_cleanup(lambda k=replica["KeyId"]: _retire_key(kms_far, k))
    _wait_enabled(kms, primary["KeyId"])
    far = _wait_enabled(kms_far, replica["KeyId"])

    # The two ARNs name one multi-Region key and differ only in their Region.
    assert far["KeyId"] == primary["KeyId"] and far["Arn"] != primary["Arn"], (
        f"replica KeyId {far['KeyId']!r} / ARN {far['Arn']!r} versus primary KeyId "
        f"{primary['KeyId']!r} / ARN {primary['Arn']!r}: expected one key id under two ARNs"
    )
    assert far["Arn"].split(":")[3] == replica_region, (
        f"the replica ARN {far['Arn']!r} does not name Region {replica_region!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-ccregion-")
    ctx.on_cleanup(lambda n=name: _drop_repository(cc, n))
    expected = ("EncryptionKeyNotFoundException", f"KMS key {far['Arn']} is not found")
    got = _refusal(lambda: cc.create_repository(
        repositoryName=name, kmsKeyId=far["Arn"], tags={"sim2real": "cc-key-region"}
    ))
    assert got == expected, (
        f"CreateRepository with the replica key from {replica_region} returned {got!r}, "
        f"expected {expected!r}"
    )
    absent = _refusal(lambda: cc.get_repository(repositoryName=name))
    assert absent == ("RepositoryDoesNotExistException", f"{name} for {ctx.account}"), (
        f"after the refused create GetRepository returned {absent!r}; expected the repository "
        f"not to exist"
    )

    # The legal neighbour: the same name with the primary, in this Region, is accepted.
    meta = cc.create_repository(
        repositoryName=name, kmsKeyId=primary["Arn"], tags={"sim2real": "cc-key-region"}
    )["repositoryMetadata"]
    assert meta["kmsKeyId"] == primary["Arn"], (
        f"CreateRepository with the in-Region primary reported kmsKeyId {meta['kmsKeyId']!r}, "
        f"expected {primary['Arn']!r}"
    )
    reread = cc.get_repository(repositoryName=name)["repositoryMetadata"]["kmsKeyId"]
    assert reread == primary["Arn"], (
        f"GetRepository reports kmsKeyId {reread!r}, expected {primary['Arn']!r}"
    )
    body = f"encrypted under the in-Region primary {name}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath="region.txt",
                      fileContent=body, commitMessage="in-Region key")
    blob = cc.get_blob(repositoryName=name, blobId=put["blobId"])["content"]
    assert blob == body, f"GetBlob returned {blob!r}, expected the written {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
