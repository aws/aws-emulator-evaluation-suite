"""get-file-under-a-key-policy-for-another-repository-id-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-file-under-a-key-policy-for-another-repository-id-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_LABEL = "cc-read-context"
# CodeCommit passes the repository id to KMS under this encryption context key.
_CONTEXT_CONDITION = "kms:EncryptionContext:aws:codecommit:id"
_REPO_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PROPAGATION_S = 180.0


def _key_document(account: str, context_id: str | None) -> str:
    """The account administers the key; cryptographic use is limited to one repository id."""
    root = f"arn:aws:iam::{account}:root"
    admin = {
        "Sid": "Administer",
        "Effect": "Allow",
        "Principal": {"AWS": root},
        "Action": [
            "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*",
            "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:TagResource",
            "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
        ],
        "Resource": "*",
    }
    crypto = {
        "Sid": "CryptoForOneRepository",
        "Effect": "Allow",
        "Principal": {"AWS": root},
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
        "Resource": "*",
    }
    if context_id is not None:
        crypto["Condition"] = {"StringEquals": {_CONTEXT_CONDITION: context_id}}
    return json.dumps({"Version": "2012-10-17", "Statement": [admin, crypto]})


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until it no longer reads, so the key is retired after it."""
    cc.delete_repository(repositoryName=name)
    deadline = time.monotonic() + 45
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} still reads 45 s after DeleteRepository")
        time.sleep(2)


def _answer(fn):
    """``("ok", value)`` for a served read, or ``(code, message)`` for a refusal."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _reads_until(readers: dict, wanted: dict, budget_s: float) -> None:
    """Poll every reader until all answer as ``wanted`` in one round; key policy applies eventually."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        answers = {label: _answer(fn) for label, fn in readers.items()}
        if answers == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{budget_s:.0f} s after the key policy change the reads answered {answers!r}, "
                f"expected {wanted!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CodeCommit decrypts a repository's files under its repository id as KMS encryption context:
    a key policy allowing decryption only under another id refuses GetFile with
    EncryptionKeyAccessDeniedException, and naming the repository's own id serves the bytes again.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccread-key-"),
        Policy=_key_document(ctx.account, None),
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    # Registered first, so the key is retired only after the repository is gone.
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"CreateKey returned Arn {key_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-ccread-")
    made = cc.create_repository(
        repositoryName=name, kmsKeyId=key_arn, tags={"sim2real": _LABEL}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=name: _remove_repository(cc, n))
    # Runs before the repository's delete: its reads need the key usable again.
    ctx.on_cleanup(lambda k=key_arn: kms.put_key_policy(
        KeyId=k, PolicyName="default", Policy=_key_document(ctx.account, None)))
    repo_id = made["repositoryId"]
    assert re.fullmatch(_REPO_ID, repo_id), f"CreateRepository returned repositoryId {repo_id!r}"
    assert made["kmsKeyId"] == key_arn, (
        f"CreateRepository reports kmsKeyId {made['kmsKeyId']!r}, expected the key it was given"
    )

    path = "notes/context.txt"
    body = f"stored under repository {repo_id}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath=path,
                      fileContent=body, commitMessage="add a file")
    assert re.fullmatch(r"[0-9a-f]{40}", put["commitId"]), f"PutFile commitId {put['commitId']!r}"
    readers = {
        "GetFile": lambda: cc.get_file(
            repositoryName=name, commitSpecifier="main", filePath=path)["fileContent"],
        "GetBlob": lambda: cc.get_blob(repositoryName=name, blobId=put["blobId"])["content"],
        "GetRepository": lambda: cc.get_repository(
            repositoryName=name)["repositoryMetadata"]["kmsKeyId"],
    }
    served = {"GetFile": ("ok", body), "GetBlob": ("ok", body), "GetRepository": ("ok", key_arn)}
    answers = {label: _answer(fn) for label, fn in readers.items()}
    assert answers == served, f"reads under the unrestricted key answered {answers!r}"

    # Narrow cryptographic use to an id no repository of this check holds.
    stranger = str(uuid.uuid4())
    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_document(ctx.account, stranger))
    refused = (
        "EncryptionKeyAccessDeniedException",
        f"AWS CodeCommit is not authorized to access the KMS key {key_arn}",
    )
    _reads_until(readers, {label: refused for label in readers}, _PROPAGATION_S)

    # Naming the repository's own id restores decryption of the same bytes.
    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_document(ctx.account, repo_id))
    _reads_until(readers, served, _PROPAGATION_S)
    meta = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert meta["repositoryId"] == repo_id, (
        f"GetRepository reports repositoryId {meta['repositoryId']!r}, expected {repo_id!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
