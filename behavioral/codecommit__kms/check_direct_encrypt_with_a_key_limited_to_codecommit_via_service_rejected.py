"""direct-encrypt-with-a-key-limited-to-codecommit-via-service-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-encrypt-with-a-key-limited-to-codecommit-via-service-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_LABEL = "cc-via-service"
_PROPAGATION_S = 180.0


def _key_document(account: str, via_service: str | None) -> str:
    """The account administers the key; cryptographic use only through ``via_service`` when set."""
    root = f"arn:aws:iam::{account}:root"
    manage = {
        "Sid": "Manage",
        "Effect": "Allow",
        "Principal": {"AWS": root},
        "Action": [
            "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*",
            "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:TagResource",
            "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
        ],
        "Resource": "*",
    }
    use = {
        "Sid": "Use",
        "Effect": "Allow",
        "Principal": {"AWS": root},
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
        "Resource": "*",
    }
    if via_service is not None:
        use["Condition"] = {"StringEquals": {"kms:ViaService": via_service}}
    return json.dumps({"Version": "2012-10-17", "Statement": [manage, use]})


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until it no longer reads, so its key is retired after it."""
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _encrypt_once_allowed(kms, key_arn: str, plaintext: bytes, denied: tuple) -> dict:
    """Encrypt directly; the refusal a key policy change lifts is retried while it propagates."""
    deadline = time.monotonic() + _PROPAGATION_S
    pause = 2.0
    while True:
        try:
            return kms.encrypt(KeyId=key_arn, Plaintext=plaintext)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != denied or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A key whose use is limited by kms:ViaService to CodeCommit encrypts and serves repository
    files, while the same caller's direct KMS Encrypt is refused AccessDeniedException until the
    condition is lifted.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-via-service
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:(iam|sts)::{ctx.account}:\S+", caller), (
        f"GetCallerIdentity returned Arn {caller!r}"
    )
    via = f"codecommit.{ctx.region}.amazonaws.com"

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccvia-key-"),
        Policy=_key_document(ctx.account, via),
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    # Registered first, so the key is retired only after the repository is gone.
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"CreateKey returned Arn {key_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-ccvia-")
    made = cc.create_repository(
        repositoryName=name, kmsKeyId=key_arn, tags={"sim2real": _LABEL}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=name: _remove_repository(cc, n))
    assert made["kmsKeyId"] == key_arn, (
        f"CreateRepository reports kmsKeyId {made['kmsKeyId']!r}, expected the key it was given"
    )

    path = "via/service.txt"
    body = f"encrypted through {via}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath=path, fileContent=body,
                      commitMessage="add a file")
    got = cc.get_file(repositoryName=name, commitSpecifier="main", filePath=path)["fileContent"]
    assert got == body, f"GetFile returned {got!r}, expected {body!r}"
    blob = cc.get_blob(repositoryName=name, blobId=put["blobId"])["content"]
    assert blob == body, f"GetBlob returned {blob!r}, expected {body!r}"

    plaintext = b"direct use of the repository key"
    denied = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: kms:Encrypt on resource: {key_arn} "
        f"because no resource-based policy allows the kms:Encrypt action",
    )
    got = _refusal(lambda: kms.encrypt(KeyId=key_arn, Plaintext=plaintext))
    assert got == denied, f"direct Encrypt under the ViaService key answered {got!r}"

    # Lifting the condition lets the same caller use the key directly.
    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_document(ctx.account, None))
    sealed = _encrypt_once_allowed(kms, key_arn, plaintext, denied)
    assert sealed["KeyId"] == key_arn, f"Encrypt reports KeyId {sealed['KeyId']!r}"
    opened = kms.decrypt(CiphertextBlob=sealed["CiphertextBlob"])
    assert (opened["KeyId"], opened["Plaintext"]) == (key_arn, plaintext), (
        f"Decrypt returned key {opened['KeyId']!r} and plaintext {opened['Plaintext']!r}"
    )
    again = cc.get_file(repositoryName=name, commitSpecifier="main", filePath=path)["fileContent"]
    assert again == body, f"GetFile after the policy change returned {again!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
