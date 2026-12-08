"""deploy-cfn-kinesis-stream-reserved-aws-prefix-tag-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-stream-reserved-aws-prefix-tag-key-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]


def _stack_body(stream: str, key: str) -> str:
    """A single-shard stream with the cleanup tag and one ``key`` tag."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Log": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": stream,
                    "ShardCount": 1,
                    "Tags": [{"Key": "sim2real", "Value": CHECK},
                             {"Key": key, "Value": "billing"}],
                },
            },
        },
    })


def _settle(cfn, stack_id: str, budget_s: float = 600.0) -> str:
    """The stack's first status that is not *_IN_PROGRESS, polled within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete(cfn, stack_id: str) -> None:
    """Delete the stack and fail unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished {final!r}")


def _start(ctx, cfn, stream: str, key: str) -> str:
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-awskey-stack-"),
                                TemplateBody=_stack_body(stream, key),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cfn, sid))
    return stack_id


def _log_statuses(cfn, stack_id: str) -> list:
    """The statuses the stream resource went through, oldest first."""
    out, kw = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_stack_events(**kw)
        out += [e["ResourceStatus"] for e in page["StackEvents"] if e["LogicalResourceId"] == "Log"]
        if not page.get("NextToken"):
            return out[::-1]
        kw["NextToken"] = page["NextToken"]


def _denied(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a normal return fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template tag key starting with aws: is reserved: the AWS::Kinesis::Stream fails to create
    and the stack rolls back with no stream, while the same key without the prefix is applied.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/tagging.html
    """
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")

    # Legal neighbour: the same tag key without the reserved prefix.
    plain = ctx.unique_name("sim2real-awskey-ok-")
    ok_stack = _start(ctx, cfn, plain, "cost-center")
    status = _settle(cfn, ok_stack)
    assert status == "CREATE_COMPLETE", f"the plain-key stream stack finished {status!r}"
    arn = kin.describe_stream_summary(StreamName=plain)["StreamDescriptionSummary"]["StreamARN"]
    held = {t["Key"]: t["Value"] for t in kin.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert held.get("cost-center") == "billing", (
        f"the plain-key stream holds keys {sorted(held)!r}")

    reserved = ctx.unique_name("sim2real-awskey-no-")
    no_stack = _start(ctx, cfn, reserved, "aws:cost-center")
    status = _settle(cfn, no_stack)
    assert status == "ROLLBACK_COMPLETE", f"the reserved-key stream stack finished {status!r}"
    went = _log_statuses(cfn, no_stack)
    assert ("CREATE_FAILED" in went, "CREATE_COMPLETE" in went) == (True, False), (
        f"the reserved-key stream resource went through {went!r}")
    got = _denied(lambda: kin.describe_stream_summary(StreamName=reserved))
    assert got == ("ResourceNotFoundException",
                   f"Stream {reserved} under account {ctx.account} not found."), (
        f"the rolled-back stack's stream answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
