"""deploy-stream-name-change-replaces-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stream-name-change-replaces-stream"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

#: Stack operations and stream deletion settle in minutes; the caps only stop a hung poll.
_STACK_CAP_S = 900.0
_STREAM_CAP_S = 240.0
_POLL_S = 3.0
_NOT_FOUND = "ResourceNotFoundException"


def _template(name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Ledger": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": name,
                    "ShardCount": 1,
                    "StreamModeDetails": {"StreamMode": "PROVISIONED"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {"LedgerArn": {"Value": {"Fn::GetAtt": ["Ledger", "Arn"]}}},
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


def _stream_status(kinesis, name: str) -> str | None:
    try:
        return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return None
        raise


def _stream_gone(kinesis, name: str) -> None:
    """Delete the named stream if the stack left it behind, then wait until it is gone."""
    deadline = time.monotonic() + _STREAM_CAP_S
    while True:
        status = _stream_status(kinesis, name)
        if status is None:
            return
        if status == "ACTIVE":
            try:
                kinesis.delete_stream(StreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != _NOT_FOUND:
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} still {status!r} after {_STREAM_CAP_S}s")
        time.sleep(_POLL_S)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing a stream's create-only Name is previewed as a replacement, and the update makes
    a new stream under the new name while the stream under the old name is deleted.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    first = ctx.unique_name("sim2real-xsvc-ledger-")
    second = ctx.unique_name("sim2real-xsvc-ledger-")
    stack_name = ctx.unique_name("sim2real-xsvc-rename-")

    # Backstops only: the stack deletes both streams, these find them already gone.
    ctx.on_cleanup(lambda: _stream_gone(kinesis, first))
    ctx.on_cleanup(lambda: _stream_gone(kinesis, second))
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(first),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {created['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    old_arn = kinesis.describe_stream_summary(StreamName=first)["StreamDescriptionSummary"][
        "StreamARN"
    ]

    change_set = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-rename-"),
        TemplateBody=_template(second), ChangeSetType="UPDATE",
    )["Id"]
    deadline = time.monotonic() + _STACK_CAP_S
    while True:
        described = cfn.describe_change_set(ChangeSetName=change_set)
        if described["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r}")
        time.sleep(_POLL_S)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"the change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    changes = [c["ResourceChange"] for c in described["Changes"]]
    preview = [(c["Action"], c["LogicalResourceId"], c.get("Replacement")) for c in changes]
    assert preview == [("Modify", "Ledger", "True")], (
        f"the Name change previews as {preview!r}, expected one Modify of Ledger with "
        "Replacement True"
    )
    name_details = [
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in changes[0]["Details"] if d["Target"].get("Attribute") == "Properties"
    ]
    assert ("Name", "Always") in name_details, (
        f"the property details are {name_details!r}; Name must require recreation Always"
    )

    cfn.execute_change_set(ChangeSetName=change_set)
    updated = _settle(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the update ended {updated['StackStatus']!r}, expected UPDATE_COMPLETE"
    )

    summary = kinesis.describe_stream_summary(StreamName=second)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"the new stream is {summary['StreamStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in updated.get("Outputs", [])}
    assert outputs.get("LedgerArn") == summary["StreamARN"] != old_arn, (
        f"after the rename GetAtt Arn gave {outputs.get('LedgerArn')!r}; the new stream is "
        f"{summary['StreamARN']!r}"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Ledger")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == second, (
        "the replaced resource's physical id is "
        f"{physical['StackResourceDetail']['PhysicalResourceId']!r}, not the new name"
    )

    # UPDATE_COMPLETE follows the cleanup phase that deletes the replaced stream.
    try:
        kinesis.describe_stream_summary(StreamName=first)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        gone = ("present", first)
    want = (_NOT_FOUND, f"Stream {first} under account {ctx.account} not found.")
    assert gone == want, f"the stream under the old name answers {gone!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
