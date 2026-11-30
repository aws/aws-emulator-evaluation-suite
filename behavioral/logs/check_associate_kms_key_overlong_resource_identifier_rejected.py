"""associate-kms-key-overlong-resource-identifier-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-overlong-resource-identifier-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_IDENTIFIER_MAX = 2048


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _key_policy(ctx) -> str:
    """Account administration plus use by CloudWatch Logs for this account's log groups."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Admin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "Logs", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*",
                        "kms:GenerateDataKey*", "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnLike": {
                 "kms:EncryptionContext:aws:logs:arn":
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}}},
        ],
    })


def _delete_group(logs, group: str) -> None:
    """Delete the group and wait until it is gone, so the key outlives every use of it."""
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if not any(g["logGroupName"] == group for g in found):
            return
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"log group {group!r} was still listed after its delete")


def _group(logs, group: str) -> dict:
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
             if g["logGroupName"] == group]
    assert len(found) == 1, f"DescribeLogGroups returned {len(found)} entries for the group"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateKmsKey refuses a log-group ARN padded to 2048 or 2049 characters as unparsable and
    leaves the group unencrypted; the group's own ARN then associates the key.
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-kmsid-")

    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=_key_policy(ctx),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _delete_group(logs, group))
    group_arn = _group(logs, group)["logGroupArn"]

    for length in (_IDENTIFIER_MAX, _IDENTIFIER_MAX + 1):
        padded = group_arn + "x" * (length - len(group_arn))
        got = _refusal(
            lambda v=padded: logs.associate_kms_key(kmsKeyId=key_arn, resourceIdentifier=v)
        )
        expected = ("ValidationException", f"Failed to parse {padded} to ARN")
        assert got == expected, f"a {length}-character resourceIdentifier was refused with {got!r}"
    unencrypted = _group(logs, group)
    assert "kmsKeyId" not in unencrypted, (
        f"the refused call still left the group with key {unencrypted.get('kmsKeyId')!r}"
    )

    logs.associate_kms_key(kmsKeyId=key_arn, resourceIdentifier=group_arn)
    encrypted = _group(logs, group)
    for attempt in range(10):
        if "kmsKeyId" in encrypted:
            break
        time.sleep(min(2 ** attempt, 8))
        encrypted = _group(logs, group)
    assert encrypted.get("kmsKeyId") == key_arn, (
        f"after associating by ARN the group reports key {encrypted.get('kmsKeyId')!r}, "
        "expected the created key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
