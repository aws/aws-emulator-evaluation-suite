"""ec2mr-cfnres-unknown-physical-id-rejected-with-stack-for-message."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-unknown-physical-id-rejected-with-stack-for-message"
GROUP = "negative-classes"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStackResources by an unknown or non-CloudFormation-managed PhysicalResourceId is a 400
    ValidationError "Stack for <id> does not exist", while a managed physical id resolves.
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-behav-cfnres-pid-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Param": {"Type": "AWS::SSM::Parameter",
                                "Properties": {"Type": "String", "Value": "managed"}}},
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"
    managed = cfn.list_stack_resources(
        StackName=stack)["StackResourceSummaries"][0]["PhysicalResourceId"]

    found = cfn.describe_stack_resources(PhysicalResourceId=managed)["StackResources"]
    assert [r["StackName"] for r in found] == [stack], (
        f"the reverse lookup on the managed id {managed!r} named {[r['StackName'] for r in found]!r}"
    )

    nowhere = ctx.unique_name("sim2real-behav-cfnres-nowhere-")
    code, status_code, message = _error(
        lambda: cfn.describe_stack_resources(PhysicalResourceId=nowhere))
    assert code == "ValidationError", (
        f"the reverse lookup on {nowhere!r} raised {code!r}; real AWS raises ValidationError"
    )
    assert status_code == 400, f"the reverse lookup answered HTTP {status_code}, not 400"
    assert message == f"Stack for {nowhere} does not exist", (
        f"the message was {message!r}; real AWS reports a missing STACK for the id, not a missing "
        f"resource — the reverse lookup resolves a stack first"
    )

    # And an SSM parameter that really exists but was created OUTSIDE CloudFormation fails the same
    # way: existence in the owning service is not stack membership.
    unmanaged = ctx.unique_name("sim2real-behav-cfnres-unmanaged-")
    ssm.put_parameter(Name=unmanaged, Value="not-cfn-managed", Type="String")
    ctx.on_cleanup(lambda: ssm.delete_parameter(Name=unmanaged))
    assert ssm.get_parameter(Name=unmanaged)["Parameter"]["Value"] == "not-cfn-managed", (
        f"the unmanaged parameter {unmanaged!r} did not round-trip, so the negative below would be "
        f"asserting about a resource that does not exist"
    )
    code2, _status2, message2 = _error(
        lambda: cfn.describe_stack_resources(PhysicalResourceId=unmanaged))
    assert code2 == "ValidationError", (
        f"the reverse lookup on the live-but-unmanaged parameter {unmanaged!r} raised {code2!r}"
    )
    assert message2 == f"Stack for {unmanaged} does not exist", (
        f"the message was {message2!r} — CloudFormation must not claim a resource it does not manage"
    )

    assert [r["StackName"] for r in cfn.describe_stack_resources(
        PhysicalResourceId=managed)["StackResources"]] == [stack], (
        "the managed id stopped resolving after two rejected lookups"
    )


def _error(fn) -> tuple[str, int, str]:
    """(code, http status, message) that fn() raises; raises AssertionError on success."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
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
