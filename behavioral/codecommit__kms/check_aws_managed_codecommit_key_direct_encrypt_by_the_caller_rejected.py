"""aws-managed-codecommit-key-direct-encrypt-by-the-caller-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-managed-codecommit-key-direct-encrypt-by-the-caller-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]


def _drop_repository(cc, name: str) -> None:
    """Delete one repository and wait until GetRepository no longer finds it."""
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
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The aws/codecommit managed key serves only CodeCommit: the caller whose repository it
    encrypts is refused a direct KMS Encrypt with it, while a key the caller owns accepts the same call.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    repo = ctx.unique_name("sim2real-xsvc-ccmanaged-")
    meta = cc.create_repository(
        repositoryName=repo, tags={"sim2real": "cc-managed-key"}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=repo: _drop_repository(cc, n))
    managed_arn = meta["kmsKeyId"]
    context = {"aws:codecommit:id": meta["repositoryId"]}

    # Through CodeCommit the same caller uses the managed key without restriction.
    body = f"written through the service {repo}\n".encode()
    put = cc.put_file(repositoryName=repo, branchName="main", filePath="through-service.txt",
                      fileContent=body, commitMessage="through the service")
    served = cc.get_blob(repositoryName=repo, blobId=put["blobId"])["content"]
    assert served == body, f"GetBlob returned {served!r}, expected the written {body!r}"

    # The key's metadata stays readable to the account.
    manager = kms.describe_key(KeyId=managed_arn)["KeyMetadata"]["KeyManager"]
    assert manager == "AWS", f"DescribeKey reports KeyManager {manager!r}, expected 'AWS'"

    plaintext = b"direct use of the service key"
    expected = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: kms:Encrypt on resource: {managed_arn} "
        f"because no resource-based policy allows the kms:Encrypt action",
    )
    got = _refusal(lambda: kms.encrypt(
        KeyId=managed_arn, Plaintext=plaintext, EncryptionContext=context
    ))
    assert got == expected, (
        f"a direct Encrypt with the aws/codecommit key returned {got!r}, expected {expected!r}"
    )

    # The legal neighbour: the identical call against a key the caller created succeeds.
    own = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccmanaged-own-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-managed-key"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=own["KeyId"]: _retire_key(kms, k))
    sealed = kms.encrypt(KeyId=own["Arn"], Plaintext=plaintext, EncryptionContext=context)
    assert sealed["KeyId"] == own["Arn"], (
        f"Encrypt with the caller's own key reported KeyId {sealed['KeyId']!r}, expected {own['Arn']!r}"
    )
    opened = kms.decrypt(CiphertextBlob=sealed["CiphertextBlob"], EncryptionContext=context)
    assert (opened["KeyId"], opened["Plaintext"]) == (own["Arn"], plaintext), (
        f"Decrypt returned {(opened['KeyId'], opened['Plaintext'])!r}, expected "
        f"{(own['Arn'], plaintext)!r}"
    )

    # The refusal left the repository's content and key untouched.
    after = cc.get_repository(repositoryName=repo)["repositoryMetadata"]["kmsKeyId"]
    assert after == managed_arn, f"GetRepository reports kmsKeyId {after!r}, expected {managed_arn!r}"
    again = cc.get_blob(repositoryName=repo, blobId=put["blobId"])["content"]
    assert again == body, f"GetBlob after the refusal returned {again!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
