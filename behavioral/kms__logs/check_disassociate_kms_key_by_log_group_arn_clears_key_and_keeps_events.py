"""disassociate-kms-key-by-log-group-arn-clears-key-and-keeps-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-kms-key-by-log-group-arn-clears-key-and-keeps-events"
GROUP = "log-group-encryption"
SERVICES = ["kms", "logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reported_key(logs, name: str):
    """The kmsKeyId DescribeLogGroups reports for group ``name``, ``None`` when it reports none."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page["logGroups"]:
            if g["logGroupName"] == name:
                return g, g.get("kmsKeyId")
    raise AssertionError("the log group is missing from its own prefix listing")


def _messages(logs, group: str, stream: str, want: int) -> list[str]:
    """Poll the stream from its head until it serves ``want`` events, or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        got = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if len(got) >= want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """DisassociateKmsKey given the group's ARN as resourceIdentifier clears its kmsKeyId, leaves
    the key enabled, and the group serves events written both before and after the change.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xsvc-dkla")

    key = kms.create_key(
        Description="sim2real disassociation key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    partition = key["Arn"].split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsGroupUse", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                        "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}}},
        ],
    }))

    logs.create_log_group(logGroupName=group, kmsKeyId=key["Arn"], tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    entry, reported = _reported_key(logs, group)
    assert reported == key["Arn"], f"the new group reports kmsKeyId {reported!r}"
    assert entry["logGroupArn"] == group_arn, "the group's logGroupArn is not its ARN form"

    stream = "events"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base_ms = int(time.time() * 1000)
    before = f"written under the key {group}"
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": base_ms, "message": before}])
    assert _messages(logs, group, stream, 1) == [before], "the keyed group did not serve its event"

    logs.disassociate_kms_key(resourceIdentifier=group_arn)
    # The change can take a few minutes to show; the doc allows up to five.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(330.0, max(30.0, left - 90))
    while True:
        _, reported = _reported_key(logs, group)
        if reported is None or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert reported is None, f"after DisassociateKmsKey the group still reports {reported!r}"
    state = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"disassociation left the key in state {state!r}"

    after = f"written after disassociation {group}"
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": base_ms + 1, "message": after}])
    got = _messages(logs, group, stream, 2)
    assert got == [before, after], f"the group served {got!r}, expected both events in order"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
