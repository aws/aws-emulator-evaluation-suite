"""namespace-update-to-a-never-created-kms-key-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "namespace-update-to-a-never-created-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "redshift-serverless"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused and succeeded: {answer!r}")


def _namespace(rss, name: str):
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait(read, done, *, what: str, ctx, cap_s: float = 600.0, pause_s: float = 2.0):
    """Read until ``done(value)``, bounded by the check's remaining time; raises on timeout."""
    left = ctx.time_left()
    left = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + left
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {left:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _drop_namespace(ctx, rss, name: str):
    """Delete the namespace once it accepts it, then wait until it reads absent."""

    def _run() -> None:
        for attempt in range(10):
            try:
                rss.delete_namespace(namespaceName=name)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(min(60, 5 * 2 ** attempt))
        _wait(lambda: _namespace(rss, name), lambda n: n is None,
              what=f"namespace {name} deleted", ctx=ctx, pause_s=5.0)

    return _run


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key counts only when a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateNamespace refuses a kmsKeyId naming a key KMS never created and keeps the namespace's
    key, while the same update naming a key the caller created is accepted and read back.
    """
    kms = ctx.client("kms")
    rss = ctx.client("redshift-serverless")

    key = kms.create_key(Description=f"sim2real-xsvc {CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    real_arn = key["Arn"]
    partition = real_arn.split(":")[1]
    assert real_arn == f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{key['KeyId']}", real_arn

    name = ctx.unique_name("sim2real-xsvc-rsnokey-").lower()[:64]
    created = rss.create_namespace(namespaceName=name, dbName="dev",
                                   tags=[{"key": "sim2real", "value": CHECK}])["namespace"]
    ctx.on_cleanup(_drop_namespace(ctx, rss, name))
    assert _UUID.fullmatch(created.get("namespaceId") or ""), (
        f"namespaceId is not a UUID: {created.get('namespaceId')!r}")
    original = created.get("kmsKeyId")
    assert original == "AWS_OWNED_KMS_KEY", (
        f"a namespace created without kmsKeyId reads {original!r}, expected 'AWS_OWNED_KMS_KEY'")
    _wait(lambda: _namespace(rss, name), lambda n: n is not None and n["status"] == "AVAILABLE",
          what=f"namespace {name} AVAILABLE", ctx=ctx)

    missing_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    absent = _refusal(lambda: kms.describe_key(KeyId=missing_arn))
    assert absent[0] == "NotFoundException", f"the made-up key is not absent in KMS: {absent!r}"

    got = _refusal(lambda: rss.update_namespace(namespaceName=name, kmsKeyId=missing_arn))
    assert got == ("ValidationException",
                   "Unable to proceed with requested operation. "
                   f"The key '{missing_arn}' is inaccessible. "
                   "Restore the KMS key using the AWS KMS console and retry the operation."), (
        f"refusal of a never-created key was {got!r}")
    kept = _namespace(rss, name)
    assert kept is not None and kept.get("kmsKeyId") == original, (
        f"the refused update moved kmsKeyId from {original!r} to {(kept or {}).get('kmsKeyId')!r}")

    rss.update_namespace(namespaceName=name, kmsKeyId=real_arn)
    moved = _wait(lambda: _namespace(rss, name),
                  lambda n: n["status"] == "AVAILABLE" and n.get("kmsKeyId") == real_arn,
                  what=f"namespace {name} AVAILABLE on the created key", ctx=ctx)
    assert moved["namespaceId"] == created["namespaceId"], "the accepted update replaced the namespace"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
