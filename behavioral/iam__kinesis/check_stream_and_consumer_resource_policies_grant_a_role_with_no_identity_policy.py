"""stream-and-consumer-resource-policies-grant-a-role-with-no-identity-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-and-consumer-resource-policies-grant-a-role-with-no-identity-policy"
GROUP = "resource-policy"
SERVICES = ["iam", "kinesis"]

_TAG = "stream-and-consumer-resource-policies-grant"
_SESSION = "sim2real-xsvc-reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _first_refusal(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises once fresh role credentials are recognised (they can lag)."""
    delay = 1.0
    for _ in range(10):
        got = _refusal(fn)
        if got[0] != "UnrecognizedClientException":
            return got
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the role's credentials were never recognised: {got!r}")


def _masked(message: str, **values: str) -> str:
    """``message`` with each run-specific value written as its ``<name>`` placeholder."""
    for name, value in values.items():
        message = message.replace(value, f"<{name}>")
    return message


def _retry(fn, codes: tuple[str, ...], *, attempts: int = 10, first_s: float = 1.0):
    """Call ``fn`` until it stops raising one of ``codes`` (IAM propagation), backing off."""
    delay = first_s
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_stream_active(kinesis, name: str) -> str:
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        status = summary["StreamStatus"]
        if status == "ACTIVE":
            return summary["StreamARN"]
        time.sleep(2)
    raise AssertionError(f"stream {name!r} stayed {status!r}, never ACTIVE")


def _wait_consumer_active(kinesis, consumer_arn: str) -> None:
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)[
            "ConsumerDescription"]["ConsumerStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"consumer stayed {status!r}, never ACTIVE")


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present 120 s after DeleteStream")


def _await_grant(fn, *, budget_s: float = 90.0):
    """Call ``fn`` until a resource policy grant takes effect; it raises AccessDenied until then."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the resource policy grant never took effect in {budget_s} s: "
                    f"{exc.response['Error'].get('Message')!r}"
                ) from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stream policy and a consumer policy each let a role with no identity policy call the
    actions they name on their own resource, GetResourcePolicy returns each document, and an
    action neither names stays refused.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/controlling-access.html
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-xsvc-kds-rp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    stream = ctx.unique_name("sim2real-xsvc-kds-rp-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn = _wait_stream_active(kinesis, stream)

    consumer_name = ctx.unique_name("sim2real-xsvc-cons-")
    consumer_arn = kinesis.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=consumer_name)["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(_teardown(
        lambda: kinesis.deregister_stream_consumer(ConsumerARN=consumer_arn),
        "ResourceNotFoundException"))
    _wait_consumer_active(kinesis, consumer_arn)

    creds = _retry(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
                   ("AccessDenied",))["Credentials"]
    as_role = ctx.client("kinesis", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"

    code, message = _first_refusal(lambda: as_role.describe_stream_summary(StreamARN=stream_arn))
    before = (code, _masked(message, caller=caller, stream=stream_arn))
    assert before == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: kinesis:DescribeStreamSummary on "
        "resource: <stream> because no identity-based policy allows the "
        "kinesis:DescribeStreamSummary action",
    ), f"before any policy the role's DescribeStreamSummary gave {before!r}"

    stream_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReaderDescribesStream",
            "Effect": "Allow",
            "Principal": {"AWS": [role_arn]},
            "Action": ["kinesis:DescribeStreamSummary", "kinesis:ListShards"],
            "Resource": stream_arn,
        }],
    }
    consumer_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReaderDescribesConsumer",
            "Effect": "Allow",
            "Principal": {"AWS": [role_arn]},
            "Action": "kinesis:DescribeStreamConsumer",
            "Resource": consumer_arn,
        }],
    }
    # A just-created role can be refused as a principal until IAM has propagated it.
    _retry(lambda: kinesis.put_resource_policy(ResourceARN=stream_arn,
                                               Policy=json.dumps(stream_doc)),
           ("InvalidArgumentException",))
    _retry(lambda: kinesis.put_resource_policy(ResourceARN=consumer_arn,
                                               Policy=json.dumps(consumer_doc)),
           ("InvalidArgumentException",))

    # The stored document carries a one-element principal list as the bare ARN.
    got_stream = json.loads(kinesis.get_resource_policy(ResourceARN=stream_arn)["Policy"])
    assert got_stream == _collapsed(stream_doc), f"the stream's policy read back as {got_stream!r}"
    got_consumer = json.loads(kinesis.get_resource_policy(ResourceARN=consumer_arn)["Policy"])
    assert got_consumer == _collapsed(consumer_doc), (
        f"the consumer's policy read back as {got_consumer!r}"
    )

    summary = _await_grant(lambda: as_role.describe_stream_summary(StreamARN=stream_arn))
    got_name = summary["StreamDescriptionSummary"]["StreamName"]
    assert got_name == stream, f"the role's DescribeStreamSummary named {got_name!r}"
    shards = _await_grant(lambda: as_role.list_shards(StreamARN=stream_arn))["Shards"]
    assert len(shards) == 1, f"the role's ListShards returned {len(shards)} shards, expected 1"

    consumer = _await_grant(
        lambda: as_role.describe_stream_consumer(ConsumerARN=consumer_arn))["ConsumerDescription"]
    assert consumer["ConsumerName"] == consumer_name, (
        f"the role's DescribeStreamConsumer named {consumer['ConsumerName']!r}"
    )

    code, message = _refusal(lambda: as_role.put_record(StreamARN=stream_arn, Data=b"x",
                                                        PartitionKey="pk"))
    unnamed = (code, _masked(message, caller=caller, stream=stream_arn))
    assert unnamed == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: kinesis:PutRecord on resource: "
        "<stream> because no identity-based policy allows the kinesis:PutRecord action",
    ), f"PutRecord, which no policy names, gave {unnamed!r}"
    stored = _read_shard(kinesis, stream_arn, shards[0]["ShardId"])
    assert stored == [], f"the refused PutRecord left {len(stored)} record(s) in the shard"


def _collapsed(doc: dict) -> dict:
    """``doc`` with each one-element ``Principal.AWS`` list written as its only ARN."""
    out = json.loads(json.dumps(doc))
    for statement in out["Statement"]:
        principals = statement["Principal"]["AWS"]
        if isinstance(principals, list) and len(principals) == 1:
            statement["Principal"]["AWS"] = principals[0]
    return out


def _read_shard(kinesis, stream_arn: str, shard_id: str) -> list[bytes]:
    """Every record in the shard: follow the iterator until an empty batch at the tip."""
    iterator = kinesis.get_shard_iterator(StreamARN=stream_arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    data: list[bytes] = []
    for _ in range(30):
        out = kinesis.get_records(StreamARN=stream_arn, ShardIterator=iterator)
        data.extend(r["Data"] for r in out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest") == 0:
            return data
        iterator = out["NextShardIterator"]
        time.sleep(0.5)
    raise AssertionError(f"the shard read never reached the tip; {len(data)} record(s) so far")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
