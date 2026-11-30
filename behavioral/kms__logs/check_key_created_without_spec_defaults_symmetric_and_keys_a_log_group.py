"""key-created-without-spec-defaults-symmetric-and-keys-a-log-group."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-created-without-spec-defaults-symmetric-and-keys-a-log-group"
GROUP = "key-defaults"
SERVICES = ["kms", "logs"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _bounded(ctx, desc, check, floor_s=15.0, cap_s=150.0):
    """Repeat ``check()`` until truthy, within the smaller of ``cap_s`` and the time left."""
    quit_at = time.monotonic() + cap_s
    while True:
        out = check()
        if out:
            return out
        left = ctx.time_left()
        if time.monotonic() > quit_at or (left is not None and left < floor_s):
            raise AssertionError(f"{desc} did not happen within {cap_s:.0f}s")
        time.sleep(2)


def _group_entry(logs, name):
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page["logGroups"]:
            if g["logGroupName"] == name:
                return g
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A key created with no usage or spec is an enabled customer symmetric ENCRYPT_DECRYPT key, and
    a log group created with it stores and returns events while reporting it as its key.
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    statements = [
        {"Sid": "Root", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "RegionalLogs", "Effect": "Allow",
         "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
         "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                    "kms:GenerateDataKey*", "kms:Describe*"],
         "Resource": "*",
         "Condition": {"ArnLike": {"kms:EncryptionContext:aws:logs:arn":
                                   f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:*"}}},
    ]
    key = kms.create_key(
        Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]

    def retire_key():
        try:
            _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, retire_key)

    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    observed = {f: meta.get(f) for f in
                ("KeyState", "KeyManager", "KeyUsage", "KeySpec", "Origin", "EncryptionAlgorithms")}
    defaults = {"KeyState": "Enabled", "KeyManager": "CUSTOMER", "KeyUsage": "ENCRYPT_DECRYPT",
                "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS",
                "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"]}
    assert observed == defaults, f"a key created without usage or spec reads back {observed!r}"

    plain = f"default-key payload {key_id[-6:]}".encode()
    blob = kms.encrypt(KeyId=key_id, Plaintext=plain)
    assert blob["EncryptionAlgorithm"] == "SYMMETRIC_DEFAULT", (
        f"Encrypt without an algorithm used {blob['EncryptionAlgorithm']!r}")
    back = kms.decrypt(CiphertextBlob=blob["CiphertextBlob"])
    assert (back["Plaintext"], back["KeyId"]) == (plain, key_arn), (
        f"Decrypt returned {base64.b64encode(back['Plaintext'])!r} under a key matching: "
        f"{back['KeyId'] == key_arn!r}")

    group = ctx.unique_name("sim2real-xsvc-default-key-")

    def drop_group(g=group):
        try:
            logs.delete_log_group(logGroupName=g)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _bounded(ctx, f"removal of {g!r}", lambda: _group_entry(logs, g) is None, 10.0, 60.0)

    logs.create_log_group(logGroupName=group, kmsKeyId=key_arn, tags={"sim2real": CHECK})
    _on_cleanup(ctx, drop_group)
    entry = _bounded(ctx, "the keyed group to list", lambda: _group_entry(logs, group))
    assert entry.get("kmsKeyId") == key_arn, (
        f"the group reports kmsKeyId {entry.get('kmsKeyId')!r}, expected the key it was created with")

    logs.create_log_stream(logGroupName=group, logStreamName="writer")
    sent = [f"default key event {n}" for n in range(4)]
    t0 = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="writer",
                        logEvents=[{"timestamp": t0 + n, "message": m} for n, m in enumerate(sent)])

    def stored():
        got = logs.get_log_events(logGroupName=group, logStreamName="writer",
                                  startFromHead=True)["events"]
        return [e["message"] for e in got] if len(got) >= len(sent) else None

    returned = _bounded(ctx, "the events to read back", stored)
    assert returned == sent, f"the group keyed by the default key returned {returned!r}, sent {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
