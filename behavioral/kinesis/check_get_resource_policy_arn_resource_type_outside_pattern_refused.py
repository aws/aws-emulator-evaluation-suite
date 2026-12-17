"""get-resource-policy-arn-resource-type-outside-pattern-refused."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policy-arn-resource-type-outside-pattern-refused"
GROUP = "validation"
SERVICES = ["kinesis"]

_ARN_PATTERN = "arn:aws.*:kinesis:.*:\\d{12}:.*(stream|channel|queue)/\\S+"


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


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetResourcePolicy refuses an ARN whose resource type is table, outside the stream, channel
    or queue alternation of its pattern; the stream's own ARN returns the policy put on it.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetResourcePolicy.html
    """
    kinesis = ctx.client("kinesis")
    # The regional endpoint, named the way a customer sets an endpoint override, sends the ARN
    # to the service as written instead of routing on its parsed resource type.
    regional = ctx.client(
        "kinesis", endpoint_url=ctx.service_url(f"https://kinesis.{ctx.region}.amazonaws.com"))
    name = ctx.unique_name("sim2real-behav-grp-type-")

    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=name),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    partition = arn.split(":")[1]

    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnerMayListShards",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "kinesis:ListShards",
            "Resource": arn,
        }],
    }
    kinesis.put_resource_policy(ResourceARN=arn, Policy=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_resource_policy(ResourceARN=arn),
                             "ResourceNotFoundException"))

    # Only the resource-type token differs from the stream's own ARN.
    wrong_type = f"arn:{partition}:kinesis:{ctx.region}:{ctx.account}:table/{name}"
    code, message = _refused(lambda: regional.get_resource_policy(ResourceARN=wrong_type))
    # The refused value is echoed in the message; it is matched as the ARN sent, then masked so
    # the constraint text is graded exactly with nothing from this run in it.
    assert f"Value '{wrong_type}' at 'resourceARN'" in message, (
        f"GetResourcePolicy refusal does not quote the table-type ARN it was sent: {message!r}")
    got = (code, message.replace(wrong_type, "<resourceARN>"))
    want = ("ValidationException",
            "1 validation error detected: Value '<resourceARN>' at 'resourceARN' failed to "
            f"satisfy constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}")
    assert got == want, f"GetResourcePolicy on a table-type ARN: expected {want!r}, got {got!r}"

    held = json.loads(regional.get_resource_policy(ResourceARN=arn)["Policy"])
    assert held == document, f"GetResourcePolicy on the stream ARN returned {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
