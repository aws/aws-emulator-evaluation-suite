"""ec2mr-cfnres-unknown-logical-id-rejected-on-single-but-empty-on-plural."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-unknown-logical-id-rejected-on-single-but-empty-on-plural"
GROUP = "negative-classes"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The same wrong LogicalResourceId is a 400 ValidationError on DescribeStackResource and an empty
    200 on DescribeStackResources: the two operations disagree about whether an unknown logical id is
    an error at all, and a target that unifies them breaks whichever caller relies on the other.
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-lid-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "lid"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    # POSITIVE CONTROL: a real logical id resolves on both operations.
    detail = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Queue")["StackResourceDetail"]
    assert detail["ResourceType"] == "AWS::SQS::Queue", (
        f"the control resource describes as {detail['ResourceType']!r}"
    )
    filtered = cfn.describe_stack_resources(
        StackName=stack, LogicalResourceId="Queue")["StackResources"]
    assert [r["LogicalResourceId"] for r in filtered] == ["Queue"], (
        f"filtering the plural call by a real logical id returned "
        f"{[r['LogicalResourceId'] for r in filtered]!r}"
    )

    # ONE thing broken: a logical id the template never declared.
    unknown = "NoSuchLogicalId"
    assert unknown not in json.loads(json.dumps(template))["Resources"], (
        "the 'unknown' logical id must not be in the template"
    )

    code, status_code, message = _error(
        lambda: cfn.describe_stack_resource(StackName=stack, LogicalResourceId=unknown))
    assert (code, message) == (
        "ValidationError", f"Resource {unknown} does not exist for stack {stack}"
    ), (
        f"DescribeStackResource for {unknown!r} answered code={code!r} message={message!r}; real "
        f"AWS raises ValidationError with 'Resource {unknown} does not exist for stack {stack}', "
        f"which names the resource AND the stack, which is what tells a caller the stack was found "
        f"and the resource was not"
    )
    assert status_code == 400, f"the singular call answered HTTP {status_code}, not 400"

    # The plural call does NOT reject it: 200 with an empty list.
    plural = cfn.describe_stack_resources(StackName=stack, LogicalResourceId=unknown)
    assert plural["StackResources"] == [], (
        f"DescribeStackResources for the unknown logical id returned {plural['StackResources']!r}; "
        f"real AWS returns an EMPTY list with HTTP 200 — it does not raise, and it must not fall "
        f"back to returning the whole stack"
    )
    assert plural["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the plural call answered HTTP {plural['ResponseMetadata']['HTTPStatusCode']}, not 200"
    )

    # EFFECT ABSENT: neither call invented the resource, and the real ones are untouched.
    after = sorted(s["LogicalResourceId"] for s in _summaries(cfn, stack))
    assert after == ["Param", "Queue"], (
        f"after the two failed lookups the stack lists {after!r} — a rejected read must not add or "
        f"remove a resource"
    )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _error(fn) -> tuple[str, int, str]:
    """(code, http status, message). RAISES on unexpected success."""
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
