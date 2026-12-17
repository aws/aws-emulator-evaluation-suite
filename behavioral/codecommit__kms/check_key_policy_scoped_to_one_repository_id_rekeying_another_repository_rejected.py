"""key-policy-scoped-to-one-repository-id-rekeying-another-repository-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-policy-scoped-to-one-repository-id-rekeying-another-repository-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

#: The encryption context key CodeCommit sends to KMS, whose value is the repository id.
_CONTEXT_KEY = "kms:EncryptionContext:aws:codecommit:id"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _policy(account: str, repository_ids: list) -> str:
    """Key administration for the account; cryptographic use only under the listed repository ids."""
    root = f"arn:aws:iam::{account}:root"
    statements = [
        {
            "Sid": "KeyAdministration",
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": [
                "kms:Describe*", "kms:Get*", "kms:List*", "kms:Put*", "kms:Create*",
                "kms:Enable*", "kms:Disable*", "kms:Update*", "kms:Revoke*",
                "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion",
                "kms:CancelKeyDeletion",
            ],
            "Resource": "*",
        },
    ]
    if repository_ids:
        statements.append({
            "Sid": "UseForNamedRepositoriesOnly",
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
            "Resource": "*",
            "Condition": {"StringEquals": {_CONTEXT_KEY: repository_ids}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _rekey_once_policy_applies(cc, repo: str, key_arn: str, refused: tuple) -> dict:
    """Re-key ``repo``; a key policy change propagates eventually, so the refusal it lifts is retried."""
    last = None
    for attempt in range(10):
        try:
            return cc.update_repository_encryption_key(repositoryName=repo, kmsKeyId=key_arn)
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if last != refused:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError(
        f"re-keying {repo} still refused after the key policy named its id; last answer {last!r}"
    )


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _round_trip(cc, repo: str, key_arn: str, path: str, label: str) -> None:
    """Commit one file on main (after its current tip, if any) under ``key_arn`` and read it back."""
    body = f"{label} {repo}\n".encode()
    parent = {}
    try:
        parent["parentCommitId"] = cc.get_branch(
            repositoryName=repo, branchName="main")["branch"]["commitId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BranchDoesNotExistException":
            raise
    # A key policy change propagates eventually: the refusal it lifts is retried, bounded.
    pending = (
        "EncryptionKeyAccessDeniedException",
        f"AWS CodeCommit is not authorized to access the KMS key {key_arn}",
    )
    for attempt in range(10):
        try:
            put = cc.put_file(repositoryName=repo, branchName="main", filePath=path,
                              fileContent=body, commitMessage=label, **parent)
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != pending:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    else:
        raise AssertionError(
            f"PutFile on {repo} still refused under {key_arn} after the policy named it"
        )
    got = cc.get_blob(repositoryName=repo, blobId=put["blobId"])["content"]
    assert got == body, f"GetBlob on {repo} returned {got!r}, expected the written {body!r}"


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """CodeCommit calls KMS with the repository id as encryption context: a key whose policy allows
    use only for one repository id refuses to re-key any other repository, until that id is added.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")

    # The key exists first, so LIFO teardown retires it only after both repositories are gone.
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccctx-key-"),
        Policy=_policy(ctx.account, []),
        Tags=[{"TagKey": "sim2real", "TagValue": "cc-context"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"CreateKey returned Arn {key_arn!r}, expected a key ARN in this Region and account"

    allowed_name = ctx.unique_name("sim2real-xsvc-ccctx-allowed-")
    other_name = ctx.unique_name("sim2real-xsvc-ccctx-other-")
    allowed = cc.create_repository(
        repositoryName=allowed_name, tags={"sim2real": "cc-context"}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=allowed_name: _drop_repository(cc, n))
    other = cc.create_repository(
        repositoryName=other_name, tags={"sim2real": "cc-context"}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=other_name: _drop_repository(cc, n))
    for meta in (allowed, other):
        assert re.fullmatch(_UUID, meta["repositoryId"]), (
            f"CreateRepository returned repositoryId {meta['repositoryId']!r}, expected a UUID"
        )
    assert allowed["repositoryId"] != other["repositoryId"], (
        "two repositories were given the same repositoryId"
    )
    managed_key = other["kmsKeyId"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", managed_key
    ), f"CreateRepository without a key reported kmsKeyId {managed_key!r}, expected a key ARN"
    managed = kms.describe_key(KeyId=managed_key)["KeyMetadata"]
    assert (managed["Arn"], managed["KeyManager"]) == (managed_key, "AWS"), (
        f"DescribeKey on the default repository key returned Arn/KeyManager "
        f"{(managed['Arn'], managed['KeyManager'])!r}, expected {(managed_key, 'AWS')!r}"
    )

    # Use is limited to the first repository's id.
    kms.put_key_policy(
        KeyId=key_arn, PolicyName="default",
        Policy=_policy(ctx.account, [allowed["repositoryId"]]),
    )
    expected = (
        "EncryptionKeyAccessDeniedException",
        f"AWS CodeCommit is not authorized to access the KMS key The current KMS key of this "
        f"repository or {key_arn}",
    )

    # Positive control: the repository whose id the policy names moves onto the key and serves content.
    moved = _rekey_once_policy_applies(cc, allowed_name, key_arn, expected)
    assert (moved["repositoryId"], moved["kmsKeyId"]) == (allowed["repositoryId"], key_arn), (
        f"UpdateRepositoryEncryptionKey for the named repository returned "
        f"{(moved['repositoryId'], moved['kmsKeyId'])!r}, expected "
        f"{(allowed['repositoryId'], key_arn)!r}"
    )
    _round_trip(cc, allowed_name, key_arn, "allowed.txt", "content under the scoped key")

    # Break one thing: the other repository's id is not in the policy condition.
    got = _refusal(
        lambda: cc.update_repository_encryption_key(repositoryName=other_name, kmsKeyId=key_arn)
    )
    assert got == expected, (
        f"re-keying a repository whose id the key policy does not name returned {got!r}, "
        f"expected {expected!r}"
    )
    still = cc.get_repository(repositoryName=other_name)["repositoryMetadata"]["kmsKeyId"]
    assert still == managed_key, (
        f"after the refused re-key GetRepository reports kmsKeyId {still!r}, expected the "
        f"repository to remain on {managed_key!r}"
    )
    _round_trip(cc, other_name, managed_key, "before.txt", "content under the managed key")

    # Restore: name the other repository's id too, then the identical call succeeds.
    kms.put_key_policy(
        KeyId=key_arn, PolicyName="default",
        Policy=_policy(ctx.account, [allowed["repositoryId"], other["repositoryId"]]),
    )
    rekeyed = _rekey_once_policy_applies(cc, other_name, key_arn, expected)
    assert (rekeyed["kmsKeyId"], rekeyed["originalKmsKeyId"]) == (key_arn, managed_key), (
        f"the restored re-key returned kmsKeyId/originalKmsKeyId "
        f"{(rekeyed['kmsKeyId'], rekeyed['originalKmsKeyId'])!r}, expected "
        f"{(key_arn, managed_key)!r}"
    )
    now = cc.get_repository(repositoryName=other_name)["repositoryMetadata"]["kmsKeyId"]
    assert now == key_arn, f"GetRepository reports kmsKeyId {now!r}, expected {key_arn!r}"
    _round_trip(cc, other_name, key_arn, "after.txt", "content under the widened key")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
