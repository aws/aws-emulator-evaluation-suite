"""associate-kms-key-by-log-group-arn-rekeys-existing-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-by-log-group-arn-rekeys-existing-group"
GROUP = "log-group-encryption"
SERVICES = ["kms", "logs"]


def _absent_ok(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until it is no longer listed, before any key is retired."""
    _absent_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
    end = time.monotonic() + 60
    while True:
        if _group(logs, name) is None:
            return
        if time.monotonic() > end:
            raise AssertionError("log group still listed a minute after DeleteLogGroup")
        time.sleep(2)


def _group(logs, name: str) -> dict | None:
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page["logGroups"]:
            if g["logGroupName"] == name:
                return g
    return None


def _key_for_group(ctx, kms, group_arn: str) -> str:
    """A symmetric key whose policy lets Logs use it for exactly this group's context."""
    arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-lgarn-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=arn: _absent_ok(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    partition = arn.split(":")[1]
    kms.put_key_policy(KeyId=arn, PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Effect": "Allow", "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                        "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}}},
        ],
    }))
    return arn


def _key_shown(logs, name: str, want: str | None) -> dict:
    """DescribeLogGroups until the group reports ``want`` as its key; association can lag."""
    end = time.monotonic() + 300
    while True:
        g = _group(logs, name)
        assert g is not None, "the log group disappeared while waiting for its key to change"
        if g.get("kmsKeyId") == want:
            return g
        if time.monotonic() > end:
            raise AssertionError(
                f"after 300 s the group reports kmsKeyId of shape {str(g.get('kmsKeyId'))[:20]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AssociateKmsKey addressed by the log group's ARN keys an existing group, a second call moves
    it to another key, and events ingested before and after each change all read back in order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_AssociateKmsKey.html
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")

    name = ctx.unique_name("sim2real-xsvc-lgarn-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{name}"
    first = _key_for_group(ctx, kms, group_arn)
    second = _key_for_group(ctx, kms, group_arn)

    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))
    logs.create_log_stream(logGroupName=name, logStreamName="app")
    assert "kmsKeyId" not in _group(logs, name), "a group created without a key reports one"

    base = int(time.time() * 1000)

    def _put(i: int, text: str) -> None:
        logs.put_log_events(logGroupName=name, logStreamName="app",
                            logEvents=[{"timestamp": base + i, "message": text}])

    _put(0, "before-any-key")
    logs.associate_kms_key(resourceIdentifier=group_arn, kmsKeyId=first)
    _key_shown(logs, name, first)
    _put(1, "under-first-key")

    logs.associate_kms_key(resourceIdentifier=group_arn, kmsKeyId=second)
    shown = _key_shown(logs, name, second)
    assert shown.get("kmsKeyId") != first, "the second association left the first key in place"
    _put(2, "under-second-key")

    want = ["before-any-key", "under-first-key", "under-second-key"]
    end = time.monotonic() + 60
    while True:
        events = logs.get_log_events(logGroupName=name, logStreamName="app",
                                     startFromHead=True)["events"]
        seen = [e["message"] for e in events]
        if seen == want or time.monotonic() > end:
            break
        time.sleep(2)
    assert seen == want, f"GetLogEvents returned {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
