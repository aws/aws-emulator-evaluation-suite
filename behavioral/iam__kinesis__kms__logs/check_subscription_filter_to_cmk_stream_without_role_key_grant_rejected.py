"""subscription-filter-to-cmk-stream-without-role-key-grant-rejected."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-to-cmk-stream-without-role-key-grant-rejected"
GROUP = "encrypted-stream-delivery-role"
SERVICES = ["iam", "kinesis", "kms", "logs"]

_TAG = {"Key": "sim2real", "Value": "cmk-stream-subscription"}
# The refusal names the assumed-role session CloudWatch Logs opened, whose id is minted per call.
_SESSION = re.compile(r"^(.* User [A-Z0-9]+):[0-9a-f]{32} ")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=False)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _grant(iam, role: str, sid: str, action: str, resource: str) -> None:
    iam.put_role_policy(
        RoleName=role, PolicyName=sid,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
        }),
    )


def _subscribe_retrying(logs, group, stream_arn, role_arn) -> None:
    """PutSubscriptionFilter, retried while a freshly written role or policy propagates."""
    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=group, filterName="to-stream", filterPattern="",
                destinationArn=stream_arn, roleArn=role_arn,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _data_lines(kinesis, stream: str, group: str, wanted: str, budget_s: float = 120) -> list[str]:
    """Messages delivered from ``group`` read off the stream, until ``wanted`` is among them."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    lines: list[str] = []
    deadline = time.monotonic() + budget_s
    while wanted not in lines:
        if time.monotonic() > deadline:
            raise AssertionError(f"{wanted!r} never reached the encrypted stream; saw {lines!r}")
        out = kinesis.get_records(ShardIterator=it, Limit=100)
        it = out["NextShardIterator"]
        for rec in out["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env.get("messageType") == "DATA_MESSAGE" and env["logGroup"] == group:
                lines.extend(e["message"] for e in env["logEvents"])
        time.sleep(3)
    return lines


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A subscription filter to a KMS-encrypted stream is refused when its role may PutRecord but not
    use the stream's key; with the key grant added the same call succeeds and lines arrive decrypted.
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-cmkstream-")
    full_role = ctx.unique_name("sim2real-cmk-full-")
    put_only = ctx.unique_name("sim2real-cmk-putonly-")
    group_ctl = ctx.unique_name("sim2real-cmk-ctl-")
    group_neg = ctx.unique_name("sim2real-cmk-neg-")

    key_arn = kms.create_key(
        Description="sim2real encrypted stream subscription",
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once the stream that uses the key is gone.
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    roles, role_ids = {}, {}
    for name in (full_role, put_only):
        made = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust, Tags=[_TAG])["Role"]
        roles[name], role_ids[name] = made["Arn"], made["RoleId"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={_TAG["Key"]: _TAG["Value"]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    waiter = kinesis.get_waiter("stream_exists")
    waiter.wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    kinesis.start_stream_encryption(StreamName=stream, EncryptionType="KMS", KeyId=key_arn)
    waiter.wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]
    created_s = int(summary["StreamCreationTimestamp"].timestamp())
    assert (summary.get("EncryptionType"), summary.get("KeyId")) == ("KMS", key_arn), (
        f"the stream reports encryption {summary.get('EncryptionType')!r}, "
        f"key matches={summary.get('KeyId') == key_arn}"
    )

    for name in (full_role, put_only):
        _grant(iam, name, "put", "kinesis:PutRecord", stream_arn)
    _grant(iam, full_role, "key", "kms:GenerateDataKey", key_arn)

    for group in (group_ctl, group_neg):
        logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))

    # Control: the role that may also use the key subscribes the first group.
    _subscribe_retrying(logs, group_ctl, stream_arn, roles[full_role])
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group_ctl, filterName="to-stream"),
        "ResourceNotFoundException",
    ))

    # Break one thing: the second role lacks kms:GenerateDataKey on the stream's key.
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group_neg, filterName="to-stream"),
        "ResourceNotFoundException",
    ))
    # While the role's PutRecord grant is still propagating the refusal names PutRecord instead.
    for attempt in range(6):
        code, message = _refusal(lambda: logs.put_subscription_filter(
            logGroupName=group_neg, filterName="to-stream", filterPattern="",
            destinationArn=stream_arn, roleArn=roles[put_only],
        ))
        if "kinesis:PutRecord" not in message:
            break
        time.sleep(2 ** attempt)
    expected = (
        "Could not deliver test message to specified Kinesis stream. "
        f"User {role_ids[put_only]}:<session> is not authorized to encrypt records in stream "
        f"{ctx.account}:{stream}:{created_s}"
    )
    message = _SESSION.sub(r"\1:<session> ", message)
    assert (code, message) == ("InvalidParameterException", expected), (
        f"subscribing through a role without the key grant answered {code!r}: {message!r}"
    )
    left = logs.describe_subscription_filters(logGroupName=group_neg)["subscriptionFilters"]
    assert left == [], f"the refused call left {len(left)} subscription filter(s) on the group"

    # Restore: grant the key to the same role; the identical call succeeds and delivers.
    _grant(iam, put_only, "key", "kms:GenerateDataKey", key_arn)
    _subscribe_retrying(logs, group_neg, stream_arn, roles[put_only])
    logs.create_log_stream(logGroupName=group_neg, logStreamName="app")
    marker = f"encrypted-delivery {ctx.unique_name('line-')}"
    logs.put_log_events(
        logGroupName=group_neg, logStreamName="app",
        logEvents=[{"timestamp": int(time.time() * 1000), "message": marker}],
    )
    lines = _data_lines(kinesis, stream, group_neg, marker)
    assert marker in lines, f"the re-granted subscription delivered {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
