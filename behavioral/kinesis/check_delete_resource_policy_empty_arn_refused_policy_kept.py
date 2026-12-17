"""delete-resource-policy-empty-arn-refused-policy-kept."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-empty-arn-refused-policy-kept"
GROUP = "validation"
SERVICES = ["kinesis"]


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


def _policy(kinesis, arn):
    """The stream's resource policy as GetResourcePolicy returns it, parsed."""
    return json.loads(kinesis.get_resource_policy(ResourceARN=arn)["Policy"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses an empty ResourceARN, below its minimum length of 1, and the
    stream keeps its policy; the stream's own ARN then deletes it, leaving an empty document.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DeleteResourcePolicy.html
    """
    kinesis = ctx.client("kinesis")
    # An endpoint override and no client-side validation send the empty ARN as written.
    raw = ctx.client(
        "kinesis",
        endpoint_url=ctx.service_url(f"https://kinesis.{ctx.region}.amazonaws.com"),
        config=Config(parameter_validation=False),
    )
    name = ctx.unique_name("sim2real-behav-drp-empty-")

    kinesis.create_stream(StreamName=name, ShardCount=1)
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=name),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnerMayDescribe",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary"],
            "Resource": arn,
        }],
    }
    kinesis.put_resource_policy(ResourceARN=arn, Policy=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_resource_policy(ResourceARN=arn),
                             "ResourceNotFoundException"))
    before = _policy(kinesis, arn)
    assert before == document, f"GetResourcePolicy after the put returned {before!r}"

    code, message = _refused(lambda: raw.delete_resource_policy(ResourceARN=""))
    # AWS lists the two violated constraints in either order, so the clauses are graded as a set.
    head, _, body = message.partition(": ")
    got = (code, head, sorted(body.split("; ")))
    want = ("ValidationException", "2 validation errors detected", sorted([
        "Value '' at 'resourceARN' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
        "Value '' at 'resourceARN' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        "arn:aws.*:kinesis:.*:\\d{12}:.*(stream|channel|queue)/\\S+",
    ]))
    assert got == want, f"DeleteResourcePolicy on an empty ARN: expected {want!r}, got {got!r}"
    kept = _policy(kinesis, arn)
    assert kept == document, f"the refused delete left the policy as {kept!r}"

    raw.delete_resource_policy(ResourceARN=arn)
    after = _policy(kinesis, arn)
    assert after == {}, f"GetResourcePolicy after the delete returned {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
