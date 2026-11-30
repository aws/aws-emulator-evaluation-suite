"""associate-kms-key-with-rsa-key-rejected-symmetric-twin-encrypts-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-with-rsa-key-rejected-symmetric-twin-encrypts-events"
GROUP = "key-spec"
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


def _wait(ctx, what, probe, floor_s=20.0, cap_s=180.0):
    """Poll ``probe`` until it returns a truthy value, bounded by the check's remaining time."""
    deadline = time.monotonic() + cap_s
    while True:
        got = probe()
        if got:
            return got
        left = ctx.time_left()
        if time.monotonic() > deadline or (left is not None and left < floor_s):
            raise AssertionError(f"timed out after {cap_s:.0f}s waiting for {what}")
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _swallow(call, *gone):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _logs_key_policy(partition, account, region):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsService", "Effect": "Allow",
             "Principal": {"Service": f"logs.{region}.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKey*", "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnLike": {
                 "kms:EncryptionContext:aws:logs:arn":
                     f"arn:{partition}:logs:{region}:{account}:*"}}},
        ],
    })


def _new_key(ctx, kms, policy, spec):
    meta = kms.create_key(
        Description=f"sim2real-xsvc {spec} key for log group encryption",
        KeyUsage="ENCRYPT_DECRYPT", KeySpec=spec, Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, _swallow(
        lambda k=meta["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    return meta["Arn"]


def _group_key(logs, name):
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page["logGroups"]:
            if g["logGroupName"] == name:
                return g.get("kmsKeyId")
    raise AssertionError(f"log group {name!r} is missing from DescribeLogGroups")


def _drop_group(ctx, logs, name):
    """Delete the group and wait until it no longer lists, so its key outlives it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone():
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        return not any(g["logGroupName"] == name for g in groups)

    _wait(ctx, f"log group {name!r} to disappear", gone, floor_s=10.0, cap_s=60.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AssociateKmsKey refuses an RSA encryption key and leaves the group unkeyed, while a symmetric
    key under the same policy is accepted, the RSA key stays refused over it, and the keyed group
    stores and returns ingested events.
    """
    _FAILED_TEARDOWNS.clear()
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    policy = _logs_key_policy(partition, ctx.account, ctx.region)

    rsa_arn = _new_key(ctx, kms, policy, "RSA_2048")
    sym_arn = _new_key(ctx, kms, policy, "SYMMETRIC_DEFAULT")
    rsa_meta = kms.describe_key(KeyId=rsa_arn)["KeyMetadata"]
    assert (rsa_meta["KeySpec"], rsa_meta["KeyUsage"]) == ("RSA_2048", "ENCRYPT_DECRYPT"), (
        f"the asymmetric key reads back as {rsa_meta['KeySpec']!r}/{rsa_meta['KeyUsage']!r}")

    group = ctx.unique_name("sim2real-xsvc-rsa-assoc-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    _on_cleanup(ctx, lambda g=group: _drop_group(ctx, logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="events")

    got = _refusal(lambda: logs.associate_kms_key(logGroupName=group, kmsKeyId=rsa_arn))
    expected = (
        "InvalidParameterException",
        "Invalid key usage specified, only encrypt/decrypt are supported.",
    )
    assert got == expected, f"AssociateKmsKey with an RSA_2048 key answered {got!r}, expected {expected!r}"
    assert _group_key(logs, group) is None, (
        f"after the refused association the group reports kmsKeyId {_group_key(logs, group)!r}")

    logs.associate_kms_key(logGroupName=group, kmsKeyId=sym_arn)
    keyed = _wait(ctx, "the group to report the symmetric key",
                  lambda: _group_key(logs, group) == sym_arn)
    assert keyed is True, f"the group never reported the symmetric key {sym_arn!r}"

    again = _refusal(lambda: logs.associate_kms_key(logGroupName=group, kmsKeyId=rsa_arn))
    assert again == expected, (
        f"re-associating the RSA key over the symmetric one answered {again!r}, expected {expected!r}")
    held = _group_key(logs, group)
    assert held == sym_arn, f"after the second refusal the group reports {held!r}, not the symmetric key"

    lines = [f"rsa-refused-line-{i}" for i in range(3)]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="events",
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(lines)],
    )

    def read_back():
        evs = logs.get_log_events(logGroupName=group, logStreamName="events",
                                  startFromHead=True)["events"]
        return [e["message"] for e in evs] if len(evs) >= len(lines) else None

    messages = _wait(ctx, "the events to read back from the keyed group", read_back)
    assert messages == lines, f"the keyed group returned {messages!r}, expected {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
