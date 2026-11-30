"""ec2mr-cfnres-absent-stack-name-rejected-across-both-plural-ops."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-absent-stack-name-rejected-across-both-plural-ops"
GROUP = "negative-classes"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A never-created stack name is ValidationError (HTTP 400, exact message) from all three
    resource reads, while the same reads succeed on a live control stack; nothing is created."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-neg-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Param": {"Type": "AWS::SSM::Parameter",
                                "Properties": {"Type": "String", "Value": "control"}}},
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    # POSITIVE CONTROL first, so a target that rejects everything cannot pass the negatives below.
    control = cfn.list_stack_resources(StackName=stack)["StackResourceSummaries"]
    assert [r["LogicalResourceId"] for r in control] == ["Param"], (
        f"the control stack lists {[r['LogicalResourceId'] for r in control]!r}, expected ['Param']"
    )
    assert len(cfn.describe_stack_resources(StackName=stack)["StackResources"]) == 1, (
        "the control stack must describe exactly its one resource"
    )
    assert cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Param")["StackResourceDetail"]["ResourceStatus"] \
        == "CREATE_COMPLETE", "the control resource must describe as CREATE_COMPLETE"

    # ONE thing is broken: a stack name nothing ever created. Nothing else changes.
    absent = ctx.unique_name("sim2real-behav-cfnres-absent-")
    assert absent != stack, "the absent name must differ from the control stack's"

    for op, call, expected_message in (
        ("list_stack_resources", lambda: cfn.list_stack_resources(StackName=absent),
         f"Stack with id {absent} does not exist"),
        ("describe_stack_resources", lambda: cfn.describe_stack_resources(StackName=absent),
         f"Stack with id {absent} does not exist"),
        ("describe_stack_resource",
         lambda: cfn.describe_stack_resource(StackName=absent, LogicalResourceId="Param"),
         f"Stack '{absent}' does not exist"),
    ):
        code, status_code, message = _error(call)
        assert code == "ValidationError", (
            f"{op} on the absent stack {absent!r} raised {code!r}; real AWS raises ValidationError"
        )
        assert status_code == 400, (
            f"{op} on an absent stack returned HTTP {status_code}; real AWS answers 400, and a 404 "
            f"here sends every retry layer down a different path"
        )
        assert message == expected_message, (
            f"{op}'s message was {message!r}, expected {expected_message!r}; real AWS says the stack "
            f"does not exist, which is what distinguishes an unknown stack from a malformed request"
        )

    # The EFFECT is absent too: no resource was invented for the name, and the name did not become a
    # stack by being asked about.
    listed = {s["StackName"] for page in cfn.get_paginator("list_stacks").paginate()
              for s in page["StackSummaries"] if s["StackStatus"] != "DELETE_COMPLETE"}
    assert absent not in listed, (
        f"{absent!r} appears in ListStacks after three failed reads — a rejected read must not "
        f"create the stack it rejected"
    )
    assert stack in listed, (
        f"the control stack {stack!r} is missing from ListStacks, so the listing itself is unsound"
    )


def _error(fn) -> tuple[str, int, str]:
    """Return (code, http status, message); RAISES if the call unexpectedly succeeds."""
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
