"""deploy-stream-getatt-undeclared-logical-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stream-getatt-undeclared-logical-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

#: A one-stream stack settles in a minute or two; the cap only stops a hung poll.
_STACK_CAP_S = 600.0
_POLL_S = 3.0


def _template(name: str, target: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Clicks": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": name,
                    "ShardCount": 1,
                    "StreamModeDetails": {"StreamMode": "PROVISIONED"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {"ClicksArn": {"Value": {"Fn::GetAtt": [target, "Arn"]}}},
    })


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that is accepted raises instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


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


def _remove_named_stack(cfn, stack_name: str) -> None:
    """Delete a stack known only by name, if CloudFormation holds one under it."""
    try:
        stack_id = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    _remove_stack(cfn, stack_id)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a template whose Fn::GetAtt Arn names an undeclared logical id and
    creates no stack or stream; aimed at the declared stream, the same template deploys it.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    refused_stream = ctx.unique_name("sim2real-xsvc-clk-")
    refused_stack = ctx.unique_name("sim2real-xsvc-undecl-")
    ctx.on_cleanup(lambda: _remove_named_stack(cfn, refused_stack))
    got = _refusal(
        lambda: cfn.create_stack(
            StackName=refused_stack, TemplateBody=_template(refused_stream, "Click"),
            Tags=labels,
        )
    )
    want = (
        "ValidationError",
        "Template error: instance of Fn::GetAtt references undefined resource Click",
    )
    assert got == want, f"CreateStack with GetAtt Click.Arn answered {got!r}, want {want!r}"

    no_stack = _refusal(lambda: cfn.describe_stacks(StackName=refused_stack))
    want_no_stack = ("ValidationError", f"Stack with id {refused_stack} does not exist")
    assert no_stack == want_no_stack, f"the refused stack describes as {no_stack!r}"
    no_stream = _refusal(lambda: kinesis.describe_stream_summary(StreamName=refused_stream))
    want_no_stream = (
        "ResourceNotFoundException",
        f"Stream {refused_stream} under account {ctx.account} not found.",
    )
    assert no_stream == want_no_stream, f"the refused template's stream answers {no_stream!r}"

    control_stream = ctx.unique_name("sim2real-xsvc-clk-")
    control_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-decl-"),
        TemplateBody=_template(control_stream, "Clicks"), Tags=labels,
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, control_id))
    stack = _settle(cfn, control_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the control stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    summary = kinesis.describe_stream_summary(StreamName=control_stream)
    arn = summary["StreamDescriptionSummary"]["StreamARN"]
    assert outputs.get("ClicksArn") == arn, (
        f"GetAtt Clicks.Arn gave {outputs.get('ClicksArn')!r}, the stream is {arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
