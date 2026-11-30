"""ec2mr-cfnres-stackid-arn-and-name-resolve-identically."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-stackid-arn-and-name-resolve-identically"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StackName accepts the stack name or its full stack-id ARN (not the bare uuid), and both
    spellings return identical resources from ListStackResources, DescribeStackResources and
    DescribeStackResource.
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-ident-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "ident"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    created = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    stack_id = created["StackId"]
    # Parsed structurally, never by splitting on '/': the ARN's own fields are what identify it.
    parts = stack_id.split(":")
    assert parts[:3] == ["arn", "aws", "cloudformation"], (
        f"create_stack returned StackId {stack_id!r}, which is not a CloudFormation ARN"
    )
    assert parts[3] == ctx.region, (
        f"the StackId names region {parts[3]!r} but the client is in {ctx.region!r}"
    )
    assert cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackId"] == stack_id, (
        f"describe_stacks reports a StackId other than the one create_stack returned ({stack_id!r})"
    )

    by_name = _by_logical(cfn.list_stack_resources(StackName=stack)["StackResourceSummaries"])
    by_arn = _by_logical(cfn.list_stack_resources(StackName=stack_id)["StackResourceSummaries"])
    assert by_arn == by_name, (
        f"ListStackResources by ARN returned {by_arn!r} and by name {by_name!r} — one stack, two "
        f"handles, and they must resolve to the same resources"
    )

    d_name = cfn.describe_stack_resources(StackName=stack)["StackResources"]
    d_arn = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    assert _by_logical(d_arn) == _by_logical(d_name), (
        f"DescribeStackResources by ARN returned {_by_logical(d_arn)!r} and by name "
        f"{_by_logical(d_name)!r}"
    )
    assert {r["StackId"] for r in d_arn} == {stack_id}, (
        f"the ARN-addressed describe stamped StackId {sorted({r['StackId'] for r in d_arn})!r} on "
        f"its elements, not {stack_id!r}"
    )

    single_name = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Queue")["StackResourceDetail"]
    single_arn = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Queue")["StackResourceDetail"]
    assert single_arn["PhysicalResourceId"] == single_name["PhysicalResourceId"], (
        f"the singular call disagrees across handles: {single_arn['PhysicalResourceId']!r} by ARN vs "
        f"{single_name['PhysicalResourceId']!r} by name"
    )

    # The uuid alone is not a handle: a stack is addressable by name or by full ARN only.
    bare_uuid = stack_id.rsplit("/", 1)[-1]
    code, message = _error(lambda: cfn.list_stack_resources(StackName=bare_uuid))
    assert code == "ValidationError", (
        f"ListStackResources accepted the bare stack uuid {bare_uuid!r} with {code!r}; real AWS "
        f"rejects it with ValidationError"
    )
    assert message == f"Stack with id {bare_uuid} does not exist", (
        f"ListStackResources on the bare stack uuid answered {message!r}"
    )


def _by_logical(rows: list[dict]) -> dict[str, str]:
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}


def _error(fn) -> tuple[str, str]:
    """(code, message) that fn() raises; raises AssertionError when the call succeeds."""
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
