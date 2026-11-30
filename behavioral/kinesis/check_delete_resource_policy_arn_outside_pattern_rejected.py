"""delete-resource-policy-arn-outside-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-arn-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _remove_stream(kinesis, name):
    """Delete the stream; nothing else depends on it."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_policy(kinesis, arn):
    """Delete the stream's policy; a stream already gone has none left."""
    try:
        kinesis.delete_resource_policy(ResourceARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stored(kinesis, arn):
    """The resource policy GetResourcePolicy returns for ``arn``, parsed."""
    return json.loads(kinesis.get_resource_policy(ResourceARN=arn)["Policy"])


@tags("plane:data", "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "dp:api")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a stream ARN whose name segment holds a space and keeps the
    policy; the same ARN without the space deletes it.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-drp-pattern-")

    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(lambda: _remove_stream(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountDescribe",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": "kinesis:DescribeStreamSummary",
            "Resource": arn,
        }],
    }
    kinesis.put_resource_policy(ResourceARN=arn, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda: _drop_policy(kinesis, arn))
    held = _stored(kinesis, arn)
    assert held == policy, f"GetResourcePolicy returned {held!r} after the put"

    # One token changed: a space in the stream name breaks the pattern's non-space tail.
    bad_arn = arn + " x"
    got = _refusal(lambda: kinesis.delete_resource_policy(ResourceARN=bad_arn))
    want = ("ValidationException",
            f"1 validation error detected: Value '{bad_arn}' at 'resourceARN' failed to satisfy "
            "constraint: Member must satisfy regular expression pattern: "
            "arn:aws.*:kinesis:.*:\\d{12}:.*(stream|channel|queue)/\\S+")
    assert got == want, f"refusal of {bad_arn!r}: expected {want!r}, got {got!r}"
    kept = _stored(kinesis, arn)
    assert kept == policy, f"the refused delete changed the stored policy to {kept!r}"

    kinesis.delete_resource_policy(ResourceARN=arn)
    after = _stored(kinesis, arn)
    assert after == {}, f"GetResourcePolicy returned {after!r} after the legal delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
