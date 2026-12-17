"""create-repository-with-a-key-policy-lacking-crypto-actions-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-a-key-policy-lacking-crypto-actions-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_TAG = "create-repository-with-a-key-policy-lacking-crypto-actions-rejected"

# Management actions only: the account principal may administer the key but not use it.
_ADMIN_ACTIONS = [
    "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
    "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
    "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
]
# The cryptographic actions the repository encryption guide says must be allowed explicitly.
_CRYPTO_ACTIONS = [
    "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey",
]


def _policy(partition: str, account: str, *, crypto: bool) -> str:
    root = f"arn:{partition}:iam::{account}:root"
    statements = [{"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": _ADMIN_ACTIONS, "Resource": "*"}]
    if crypto:
        statements.append({"Sid": "UseForRepositories", "Effect": "Allow",
                           "Principal": {"AWS": root}, "Action": _CRYPTO_ACTIONS,
                           "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _guarded(undo, *gone: str):
    """A teardown that treats only the named not-found codes as already done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _drop_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until GetRepository no longer finds it."""
    cc.delete_repository(repositoryName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except cc.exceptions.RepositoryDoesNotExistException:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} still readable 60 s after delete")
        time.sleep(2)


def _create_after_policy_change(cc, name: str, key_arn: str) -> dict:
    """CreateRepository, retried only while the widened key policy is still propagating."""
    delay = 1.0
    for attempt in range(10):
        try:
            return cc.create_repository(
                repositoryName=name, kmsKeyId=key_arn, tags={"sim2real": _TAG}
            )["repositoryMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EncryptionKeyAccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A customer managed key whose policy names the account but grants it no cryptographic
    action is refused by CreateRepository; once the policy allows them the same create succeeds
    and the repository stores and returns a file under that key.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("repo-key-policy-")

    meta = kms.create_key(
        Policy=_policy(partition, ctx.account, crypto=False),
        Description="sim2real-repository-key whose policy omits cryptographic actions",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(
        _guarded(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                 "NotFoundException")
    )
    pattern = rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, key_arn), f"CreateKey returned an ARN of unexpected form: {key_arn!r}"

    # Registered before the refused create so a target that wrongly accepts it still cleans up.
    ctx.on_cleanup(lambda: _drop_repository(cc, name))

    got = _refusal(lambda: cc.create_repository(
        repositoryName=name, kmsKeyId=key_arn, tags={"sim2real": _TAG}))
    want = ("EncryptionKeyAccessDeniedException",
            f"AWS CodeCommit is not authorized to access the KMS key {key_arn}")
    assert got == want, (
        f"CreateRepository with a key the account may not use answered {got!r}, expected {want!r}"
    )
    absent = _refusal(lambda: cc.get_repository(repositoryName=name))
    want_absent = ("RepositoryDoesNotExistException", f"{name} for {ctx.account}")
    assert absent == want_absent, (
        f"after the refused create GetRepository answered {absent!r}, expected {want_absent!r}"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_policy(partition, ctx.account, crypto=True))
    stored = json.loads(kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])
    sids = sorted(s.get("Sid", "") for s in stored["Statement"])
    assert sids == ["Administer", "UseForRepositories"], f"key policy statements are {sids!r}"

    made = _create_after_policy_change(cc, name, key_arn)
    assert made["kmsKeyId"] == key_arn, (
        f"the repository reports kmsKeyId {made['kmsKeyId']!r}, expected the check's key"
    )

    payload = f"bytes stored under {name}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath="note.txt",
                      fileContent=payload, commitMessage="first file")
    assert re.fullmatch(r"[0-9a-f]{40}", put["commitId"]), f"PutFile commitId {put['commitId']!r}"
    read = cc.get_file(repositoryName=name, commitSpecifier="main", filePath="note.txt")
    assert read["fileContent"] == payload, (
        f"GetFile returned {base64.b64encode(read['fileContent'])!r}, expected "
        f"{base64.b64encode(payload)!r}"
    )
    assert read["commitId"] == put["commitId"], (
        f"GetFile read commit {read['commitId']!r}, PutFile wrote {put['commitId']!r}"
    )
    meta_now = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert meta_now["kmsKeyId"] == key_arn, f"GetRepository kmsKeyId {meta_now['kmsKeyId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
