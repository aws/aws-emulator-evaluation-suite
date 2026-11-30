"""associate-kms-key-group-name-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-group-name-outside-pattern-rejected"
GROUP = "encryption"
SERVICES = ["logs"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _group(logs, name: str) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g for page in pages for g in page["logGroups"] if g["logGroupName"] == name]


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until it is gone, so its key outlives every use."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for pause in (1, 2, 4, 8, 8):
        if not _group(logs, name):
            return
        time.sleep(pause)
    raise AssertionError(f"log group {name!r} was still listed after its delete")


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _key_for_group(ctx, kms, name: str) -> str:
    """A symmetric key whose policy lets CloudWatch Logs use it for this one group."""
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdmin",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "LogsUseForOneGroup",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
                "Action": [
                    "kms:Encrypt*",
                    "kms:Decrypt*",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:Describe*",
                ],
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}},
            },
        ],
    }
    meta = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    return meta["Arn"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """AssociateKmsKey refuses a logGroupName holding `!`, outside the name pattern, and leaves
    the group unencrypted; the valid name then binds the key and events still round-trip.
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-akk-pattern-")

    key_arn = _key_for_group(ctx, kms, name)
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))

    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))

    bad_name = name + "!"
    code, message = _refusal(lambda: logs.associate_kms_key(logGroupName=bad_name, kmsKeyId=key_arn))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logGroupName' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "[\\.\\-_/#A-Za-z0-9]+",
    ), f"a logGroupName with '!' was refused with {code!r}: {message!r}"
    before = _group(logs, name)
    assert len(before) == 1 and "kmsKeyId" not in before[0], (
        f"after the refused call the group should carry no key, DescribeLogGroups gave {before!r}"
    )

    logs.associate_kms_key(logGroupName=name, kmsKeyId=key_arn)
    after = _group(logs, name)
    assert len(after) == 1 and after[0].get("kmsKeyId") == key_arn, (
        f"the valid name did not bind the key; DescribeLogGroups gave {after!r}"
    )

    stream = "probe"
    logs.create_log_stream(logGroupName=name, logStreamName=stream)
    line = f"encrypted line for {name}"
    logs.put_log_events(
        logGroupName=name,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": line}],
    )
    got: list = []
    for pause in (1, 2, 3, 5, 8, 10, 10):
        got = [
            e["message"]
            for e in logs.get_log_events(
                logGroupName=name, logStreamName=stream, startFromHead=True
            )["events"]
        ]
        if got:
            break
        time.sleep(pause)
    assert got == [line], f"the encrypted group returned {got!r}, wanted the one line written"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
