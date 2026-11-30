"""deploy-cfn-kinesis-stream-max-record-size-applied."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-stream-max-record-size-applied"
GROUP = "deploy"
SERVICES = ['cloudformation', 'kinesis']

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Stream deployed with MaxRecordSizeInKiB=2048 reports that size and accepts a record larger
    than the 1 MiB default.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kinesis-stream.html
    """
    kin = ctx.client("kinesis")
    out = _deploy(ctx, {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Stream": {"Type": "AWS::Kinesis::Stream",
                                 "Properties": {"ShardCount": 1, "MaxRecordSizeInKiB": 2048}}},
        "Outputs": {"Name": {"Value": {"Ref": "Stream"}}},
    })
    name = out["Name"]
    summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary.get("MaxRecordSizeInKiB") == 2048, (
        f"stream {name} reports MaxRecordSizeInKiB {summary.get('MaxRecordSizeInKiB')!r}, expected 2048")
    payload = b"m" * (1536 * 1024)
    put = kin.put_record(StreamName=name, Data=payload, PartitionKey="k")
    assert put["SequenceNumber"], f"PutRecord of a 1.5 MiB record returned {put!r}"


def _poll(probe, done, *, timeout_s, interval_s, what):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting until {what}; last={last!r}")
        time.sleep(interval_s)


def _settle(cfn, stack_id: str) -> dict:
    """Poll DescribeStacks by id until the status stops ending in _IN_PROGRESS."""
    return _poll(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0],
                 lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
                 timeout_s=600, interval_s=3, what=f"stack {stack_id} settles")


def _failure_reasons(cfn, stack_id: str) -> list:
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [e.get("ResourceStatusReason") for e in events if e["ResourceStatus"].endswith("_FAILED")]


def _deploy(ctx, template: dict) -> dict:
    """CreateStack of ``template`` with its delete registered; the settled stack."""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-cfnkin-")
    stack_id = cfn.create_stack(StackName=name, TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: (cfn.delete_stack(StackName=stack_id), _settle(cfn, stack_id)))
    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}; failure reasons {_failure_reasons(cfn, stack_id)!r}")
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
