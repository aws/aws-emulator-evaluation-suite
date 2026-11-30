"""cmk-events-stay-readable-beside-later-events-after-disassociate-kms-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-events-stay-readable-beside-later-events-after-disassociate-kms-key"
GROUP = "kms-data-plane"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(ctx, group: str) -> str:
    """Account root administers the key; Logs may use it only for this one log group."""
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Admin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsUse", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*",
                        "kms:GenerateDataKey*", "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}}},
        ],
    })


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the 7-day minimum; already pending counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _group(logs, name: str) -> dict | None:
    """The DescribeLogGroups entry named exactly ``name``, read across every page."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page["logGroups"]:
            if g["logGroupName"] == name:
                return g
    return None


def _delete_group_and_wait(logs, name: str) -> None:
    """Delete the group and poll until it is gone, so the key outlives every use of it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        if _group(logs, name) is None:
            return
        time.sleep(3)
    raise AssertionError(f"log group {name!r} still listed after its delete")


def _until(read, ok, what: str, attempts: int = 40, pause_s: float = 5.0):
    """Repeat ``read()`` until ``ok(value)``; raise quoting the last value when it never holds."""
    value = None
    for _ in range(attempts):
        value = read()
        if ok(value):
            return value
        time.sleep(pause_s)
    raise AssertionError(f"{what} never held; last read {value!r}")


def _stream_events(logs, group: str, stream: str) -> list[tuple[int, str]]:
    """Every event of the stream oldest first, following the forward token until it repeats."""
    out: list[tuple[int, str]] = []
    token = None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        resp = logs.get_log_events(**kw)
        out.extend((e["timestamp"], e["message"]) for e in resp["events"])
        if resp["nextForwardToken"] == token:
            return out
        token = resp["nextForwardToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Events written while a customer-managed key encrypts a log group remain readable after
    DisassociateKmsKey, in one timestamp-ordered stream with the events written after it.
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    group = ctx.unique_name("sim2real-cmkdetach-")
    stream = "detach-stream"

    key_id = kms.create_key(
        Description="sim2real log group key detached while holding events",
        Policy=_key_policy(ctx, group),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    # Registered first, so it runs last: after the log group is gone.
    ctx.on_cleanup(lambda kid=key_id: _retire_key(kms, kid))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    logs.create_log_group(logGroupName=group, kmsKeyId=key_arn, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _delete_group_and_wait(logs, g))
    described = _group(logs, group)
    assert described is not None and described.get("kmsKeyId") == key_arn, (
        f"the new group must report kmsKeyId {key_arn!r}; described {described!r}"
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 60_000
    before = [(base + i * 100, f"sealed-{i} reading={i * 3}") for i in range(4)]
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": t, "message": m} for t, m in before])
    _until(lambda: _stream_events(logs, group, stream), lambda ev: ev == before,
           "the events written under the key reading back")

    logs.disassociate_kms_key(logGroupName=group)
    _until(lambda: _group(logs, group), lambda g: g is not None and "kmsKeyId" not in g,
           "DescribeLogGroups dropping kmsKeyId after DisassociateKmsKey")

    after = [(base + 1_000 + i * 200, f"open-{i} reading={i * 5}") for i in range(3)]
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": t, "message": m} for t, m in after])

    want = sorted(before + after)
    events = _until(lambda: _stream_events(logs, group, stream), lambda ev: len(ev) >= len(want),
                    "all seven events reading back after the disassociation")
    assert events == want, f"GetLogEvents served {events!r}, expected {want!r}"

    filtered = []
    for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"sealed-"'):
        filtered.extend((e["timestamp"], e["message"]) for e in page["events"])
    assert filtered == before, (
        f"FilterLogEvents for the key-era events returned {filtered!r}, expected {before!r}"
    )

    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"disassociation must leave the key itself alone, it is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
