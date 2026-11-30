"""deploy-stream-getatt-arn-is-service-assigned-and-usable."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-stream-getatt-arn-is-service-assigned-and-usable"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

#: A one-stream stack settles in a minute or two; the caps only stop a hung poll.
_STACK_CAP_S = 600.0
_READ_CAP_S = 60.0
_POLL_S = 3.0


def _template(name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feed": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": name,
                    "ShardCount": 1,
                    "StreamModeDetails": {"StreamMode": "PROVISIONED"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {
            "FeedArn": {"Value": {"Fn::GetAtt": ["Feed", "Arn"]}},
            "FeedRef": {"Value": {"Ref": "Feed"}},
        },
    })


def _settle(cfn, stack_id: str) -> dict:
    """The stack once it leaves every *_IN_PROGRESS status."""
    deadline = time.monotonic() + _STACK_CAP_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_STACK_CAP_S}s")
        time.sleep(_POLL_S)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE, raising on any other end state."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion ended {status!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Fn::GetAtt Arn of a templated stream resolves to the ARN Kinesis itself assigns for the
    stream, and records written addressed by that ARN are read back from the stream's shard.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-xsvc-feed-")
    stack_name = ctx.unique_name("sim2real-xsvc-arn-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"the stream is {summary['StreamStatus']!r}"
    assert outputs.get("FeedArn") == summary["StreamARN"], (
        f"GetAtt Arn gave {outputs.get('FeedArn')!r}; Kinesis reports the stream as "
        f"{summary['StreamARN']!r}"
    )
    expected_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{name}"
    assert summary["StreamARN"] == expected_arn, (
        f"the stream ARN has the form {summary['StreamARN']!r}, not the documented "
        "arn:aws:kinesis:<region>:<account>:stream/<name>"
    )
    assert outputs.get("FeedRef") == name, f"Ref of the stream gave {outputs.get('FeedRef')!r}"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Feed")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == name, (
        "the stream's physical id is not its name: "
        f"{physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )

    payload = f"addressed-by-arn-{name}".encode()
    put = kinesis.put_record(StreamARN=outputs["FeedArn"], Data=payload, PartitionKey="k")
    iterator = kinesis.get_shard_iterator(
        StreamARN=outputs["FeedArn"], ShardId=put["ShardId"],
        ShardIteratorType="AT_SEQUENCE_NUMBER", StartingSequenceNumber=put["SequenceNumber"],
    )["ShardIterator"]
    deadline = time.monotonic() + _READ_CAP_S
    seen: list = []
    while not seen:
        page = kinesis.get_records(ShardIterator=iterator, StreamARN=outputs["FeedArn"])
        seen = page["Records"]
        iterator = page["NextShardIterator"]
        if not seen and time.monotonic() > deadline:
            raise AssertionError(f"the record put by ARN was not readable in {_READ_CAP_S}s")
        if not seen:
            time.sleep(1.0)
    first = seen[0]
    assert (first["SequenceNumber"], first["Data"]) == (put["SequenceNumber"], payload), (
        f"the first record read back is ({first['SequenceNumber']!r}, {first['Data']!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
