"""ec2mr-cfnres-physical-id-lookup-returns-whole-owning-stack."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-physical-id-lookup-returns-whole-owning-stack"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeStackResources given only a PhysicalResourceId resolves the owning stack and returns
    all of its resources, the same set as the name-addressed call, not just the matched one."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-rev-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "rev"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
        },
    }
    created = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    by_name = cfn.describe_stack_resources(StackName=stack)["StackResources"]
    physical = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in by_name}
    assert set(physical) == {"Param", "Queue", "Topic"}, (
        f"the stack lists {sorted(physical)!r}, expected Param, Queue and Topic"
    )

    # One physical id per resource type, each of a different SHAPE — an SSM name, an SQS URL and an
    # SNS ARN — so the reverse lookup is exercised for non-ARN physical ids too.
    for logical, pid in sorted(physical.items()):
        found = cfn.describe_stack_resources(PhysicalResourceId=pid)["StackResources"]
        got = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in found}
        assert got == physical, (
            f"looking up {logical}'s PhysicalResourceId {pid!r} returned {got!r}; real AWS returns "
            f"the whole owning stack, which is {physical!r}"
        )
        assert {r["StackId"] for r in found} == {created["StackId"]}, (
            f"the reverse lookup on {pid!r} attributed the resources to "
            f"{sorted({r['StackId'] for r in found})!r}, not to {created['StackId']!r}"
        )

    # And the two addressing modes are mutually EXCLUSIVE, not merely redundant.
    code, message = _error(lambda: cfn.describe_stack_resources(
        StackName=stack, PhysicalResourceId=physical["Queue"]))
    assert code == "ValidationError", (
        f"passing both StackName and PhysicalResourceId returned {code!r}; real AWS rejects the "
        f"pair with ValidationError"
    )
    assert message == "Either StackName or PhysicalResourceId must be specified.", (
        f"passing both StackName and PhysicalResourceId answered {message!r}"
    )
    # The mode is DescribeStackResources' alone: the list form has no such parameter, so a caller
    # holding only a physical id cannot reach it through ListStackResources at all.
    assert "PhysicalResourceId" not in cfn.meta.service_model.operation_model(
        "ListStackResources").input_shape.members, (
        "ListStackResources' input shape declares a PhysicalResourceId member; on real AWS the "
        "reverse lookup exists only on DescribeStackResources"
    )


def _error(fn) -> tuple[str, str]:
    """Return (code, message) of the error fn() raises; RAISES if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
