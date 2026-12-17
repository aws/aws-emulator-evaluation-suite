"""asymmetric-key-for-repository-encryption-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asymmetric-key-for-repository-encryption-rejected"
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
    """Repository encryption takes only symmetric KMS keys: an RSA encrypt/decrypt key is refused
    at create and at re-key, while a symmetric key the check owns encrypts the same repository.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")

    rsa = kms.create_key(
        KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-xsvc-ccasym-rsa-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-asymmetric"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=rsa["KeyId"]: _retire_key(kms, k))
    sym = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccasym-sym-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-asymmetric"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=sym["KeyId"]: _retire_key(kms, k))
    spec = kms.describe_key(KeyId=rsa["Arn"])["KeyMetadata"]
    assert (spec["KeySpec"], spec["KeyUsage"]) == ("RSA_2048", "ENCRYPT_DECRYPT"), (
        f"the asymmetric key describes as {(spec['KeySpec'], spec['KeyUsage'])!r}, expected "
        f"('RSA_2048', 'ENCRYPT_DECRYPT')"
    )

    name = ctx.unique_name("sim2real-xsvc-ccasym-")
    ctx.on_cleanup(lambda n=name: _drop_repository(cc, n))
    at_create = _refusal(lambda: cc.create_repository(
        repositoryName=name, kmsKeyId=rsa["Arn"], tags={"sim2real": "cc-asymmetric"}
    ))
    want_create = ("EncryptionKeyInvalidUsageException", f"KMS key {rsa['Arn']} has invalid key usage")
    assert at_create == want_create, (
        f"CreateRepository with an RSA_2048 key returned {at_create!r}, expected {want_create!r}"
    )
    absent = _refusal(lambda: cc.get_repository(repositoryName=name))
    assert absent == ("RepositoryDoesNotExistException", f"{name} for {ctx.account}"), (
        f"after the refused create GetRepository returned {absent!r}; expected no repository"
    )

    # The legal neighbour: the same name with a symmetric key is accepted and serves content.
    meta = cc.create_repository(
        repositoryName=name, kmsKeyId=sym["Arn"], tags={"sim2real": "cc-asymmetric"}
    )["repositoryMetadata"]
    assert meta["kmsKeyId"] == sym["Arn"], (
        f"CreateRepository with a symmetric key reported kmsKeyId {meta['kmsKeyId']!r}, "
        f"expected {sym['Arn']!r}"
    )
    body = f"encrypted under a symmetric key {name}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath="symmetric.txt",
                      fileContent=body, commitMessage="symmetric key")

    at_rekey = _refusal(
        lambda: cc.update_repository_encryption_key(repositoryName=name, kmsKeyId=rsa["Arn"])
    )
    want_rekey = (
        "EncryptionKeyInvalidUsageException",
        f"KMS key The current KMS key of this repository or {rsa['Arn']} has invalid key usage",
    )
    assert at_rekey == want_rekey, (
        f"UpdateRepositoryEncryptionKey to an RSA_2048 key returned {at_rekey!r}, "
        f"expected {want_rekey!r}"
    )
    kept = cc.get_repository(repositoryName=name)["repositoryMetadata"]["kmsKeyId"]
    assert kept == sym["Arn"], (
        f"after the refused re-key GetRepository reports kmsKeyId {kept!r}, expected the "
        f"repository to remain on {sym['Arn']!r}"
    )
    blob = cc.get_blob(repositoryName=name, blobId=put["blobId"])["content"]
    assert blob == body, f"GetBlob after the refused re-key returned {blob!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
