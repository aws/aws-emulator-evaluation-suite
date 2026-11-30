"""deploy-cfn-kinesis-stream-read-only-warm-throughput-object-in-template-ignored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-stream-read-only-warm-throughput-object-in-template-ignored"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]


def _stream_template(stream: str, *, with_read_only: bool) -> str:
    props = {"Name": stream, "ShardCount": 1, "RetentionPeriodHours": 24}
    if with_read_only:
        props["WarmThroughputObject"] = {"TargetMiBps": 1}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Stream": {"Type": "AWS::Kinesis::Stream", "Properties": props}},
        "Outputs": {"StreamArn": {"Value": {"Fn::GetAtt": ["Stream", "Arn"]}}},
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _settled(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The first stack status that is neither in progress nor awaiting review."""
    end = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _validation_failures(cfn, stack_id: str) -> list[tuple]:
    """``(logical id, validation name, path)`` of every VALIDATION_ERROR event of the stack."""
    rows, kw = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _deploy(ctx, cfn, kin, *, with_read_only: bool):
    """Deploy one single-shard stream stack; return (stack id, stream name, stream summary)."""
    stream = ctx.unique_name("sim2real-rowt-")
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-rowt-stack-"),
        TemplateBody=_stream_template(stream, with_read_only=with_read_only),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    status = _settled(cfn, stack_id)
    failures = _validation_failures(cfn, stack_id)
    assert (status, failures) == ("CREATE_COMPLETE", []), (
        f"stack with_read_only={with_read_only} ended {status!r}, validation failures {failures!r}")
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Stream")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == stream, f"the Stream resource's physical id was {physical!r}, not {stream!r}"
    return stack_id, stream, kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]


def _shape(summary: dict) -> tuple:
    return (summary["StreamStatus"], summary["OpenShardCount"],
            summary["StreamModeDetails"]["StreamMode"], summary["RetentionPeriodHours"],
            "WarmThroughput" in summary)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stream template that sets the service-owned WarmThroughputObject deploys without a
    validation failure, and the provisioned stream Kinesis reads back is the same as a twin
    declared without it: no warm throughput, one open shard, 24 h retention."""
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")

    _, _, twin = _deploy(ctx, cfn, kin, with_read_only=False)
    stack_id, stream, summary = _deploy(ctx, cfn, kin, with_read_only=True)

    want = ("ACTIVE", 1, "PROVISIONED", 24, False)
    assert (_shape(summary), _shape(twin)) == (want, want), (
        f"stream with the read-only property read {_shape(summary)!r}, twin {_shape(twin)!r}; "
        f"expected both {want!r}")
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assert out.get("StreamArn") == summary["StreamARN"], (
        f"the StreamArn output {out.get('StreamArn')!r} is not Kinesis's own ARN for the stream")

    _remove_stack(cfn, stack_id)
    got = _refusal(lambda: kin.describe_stream_summary(StreamName=stream))
    assert got == ("ResourceNotFoundException",
                   f"Stream {stream} under account {ctx.account} not found."), (
        f"DescribeStreamSummary after the stack delete answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
