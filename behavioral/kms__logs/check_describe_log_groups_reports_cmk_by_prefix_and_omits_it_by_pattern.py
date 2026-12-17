"""describe-log-groups-reports-cmk-by-prefix-and-omits-it-by-pattern."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-groups-reports-cmk-by-prefix-and-omits-it-by-pattern"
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


def _listed(logs, **filters) -> dict[str, dict]:
    """Every log group DescribeLogGroups returns for ``filters``, keyed by name, all pages."""
    out: dict[str, dict] = {}
    for page in logs.get_paginator("describe_log_groups").paginate(**filters):
        for g in page["logGroups"]:
            out[g["logGroupName"]] = g
    return out


def _until_listed(logs, names: set[str], **filters) -> dict[str, dict]:
    """Poll a listing until every name in ``names`` appears in it."""
    deadline = time.monotonic() + 60
    while True:
        seen = _listed(logs, **filters)
        if names <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{filters!r} listed {len(names - set(seen))} own group(s) short")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A prefix listing reports a CMK group's kmsKeyId as the key's KMS ARN and none for a plain
    twin, a pattern listing returns a narrower entry without kmsKeyId, and the CMK group serves events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    stem = ctx.unique_name("sim2real-xsvc-dlgk")
    keyed, plain = f"{stem}-keyed", f"{stem}-plain"

    key = kms.create_key(
        Description="sim2real log group key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    partition = key["Arn"].split(":")[1]
    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsForThisGroup", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                        "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn":
                 f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{keyed}"}}},
        ],
    }))
    key_arn = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["Arn"]

    logs.create_log_group(logGroupName=keyed, kmsKeyId=key_arn, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=keyed),
                             "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=plain, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=plain),
                             "ResourceNotFoundException"))

    by_prefix = _until_listed(logs, {keyed, plain}, logGroupNamePrefix=stem)
    assert by_prefix[keyed].get("kmsKeyId") == key_arn, (
        f"the prefix listing reports kmsKeyId {by_prefix[keyed].get('kmsKeyId')!r} for the keyed "
        "group, expected the ARN KMS describes")
    assert "kmsKeyId" not in by_prefix[plain], (
        f"the plain group reports kmsKeyId {by_prefix[plain].get('kmsKeyId')!r}")

    by_pattern = _until_listed(logs, {keyed, plain}, logGroupNamePattern=stem.split("-")[-1])
    assert "kmsKeyId" not in by_pattern[keyed], (
        f"the pattern listing reports kmsKeyId {by_pattern[keyed].get('kmsKeyId')!r}")
    for name in (keyed, plain):
        fields = set(by_pattern[name])
        assert {"arn", "creationTime", "logGroupName"} <= fields <= set(by_prefix[name]), (
            f"the pattern listing returned fields {sorted(fields)!r}; the prefix listing "
            f"returned {sorted(by_prefix[name])!r}")
        assert by_pattern[name]["arn"] == by_prefix[name]["arn"], (
            "the pattern and prefix listings disagree on one own group's arn")

    stream = "keyed-stream"
    logs.create_log_stream(logGroupName=keyed, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    lines = [f"cmk line {i} {stem}" for i in range(3)]
    logs.put_log_events(logGroupName=keyed, logStreamName=stream, logEvents=[
        {"timestamp": now_ms + i, "message": m} for i, m in enumerate(lines)])
    deadline = time.monotonic() + 60
    while True:
        got = [e["message"] for e in logs.get_log_events(
            logGroupName=keyed, logStreamName=stream, startFromHead=True)["events"]]
        if len(got) >= len(lines) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == lines, f"the CMK group served back {got!r}, expected {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
