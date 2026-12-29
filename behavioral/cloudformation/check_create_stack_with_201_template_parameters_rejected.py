"""create-stack-with-201-template-parameters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-with-201-template-parameters-rejected"
GROUP = "template-limits"
SERVICES = ["cloudformation"]

_LIMIT = 200


def _template(count: int) -> str:
    """A template declaring ``count`` String parameters, the last one echoed as an output."""
    params = {f"Knob{i:03d}": {"Type": "String"} for i in range(1, count + 1)}
    last = f"Knob{count:03d}"
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": params,
            "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
            "Outputs": {"LastKnob": {"Value": {"Ref": last}}},
        },
        separators=(",", ":"),
    )


def _values(count: int, salt: str) -> dict:
    return {f"Knob{i:03d}": f"val-{i}-{salt}" for i in range(1, count + 1)}


def _settle(cfn, stack_ref: str, budget_s: float) -> dict:
    """Poll a stack until its status is terminal (no *_IN_PROGRESS) and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_ref)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s of polling"
            )
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    stack = _settle(cfn, stack_id, 240.0)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {stack['StackStatus']!r}, not DELETE_COMPLETE")


def _delete_if_present(cfn, name: str) -> None:
    """Delete stack ``name`` if it exists; only the stack's not-found answer means it never did."""
    try:
        stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and err["Message"].endswith("does not exist"):
            return
        raise
    _delete_stack(cfn, stack_id)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateStack takes a template of exactly 200 parameters and stores every value passed,
    but refuses one of 201 parameters with a Template format error and creates no stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html
    """
    cfn = ctx.client("cloudformation")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(300.0, left - 300.0))

    at_limit = ctx.unique_name("sim2real-behav-cfn-p200-")
    over_limit = ctx.unique_name("sim2real-behav-cfn-p201-")
    salt = at_limit[-8:]
    sent = _values(_LIMIT, salt)

    stack_id = cfn.create_stack(
        StackName=at_limit,
        TemplateBody=_template(_LIMIT),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in sent.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    assert f":stack/{at_limit}/" in stack_id, f"StackId {stack_id!r} does not name {at_limit!r}"

    stack = _settle(cfn, stack_id, wait_s)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the 200-parameter stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    stored = {p["ParameterKey"]: p["ParameterValue"] for p in stack.get("Parameters", [])}
    assert len(stored) == _LIMIT, f"the stack stores {len(stored)} parameters, expected {_LIMIT}"
    assert stored == sent, (
        f"stored values differ for {sorted(k for k in sent if stored.get(k) != sent[k])[:5]!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert outputs == {"LastKnob": sent[f"Knob{_LIMIT:03d}"]}, (
        f"outputs were {outputs!r}, expected LastKnob to echo the 200th parameter"
    )

    # Registered first so that an accepted request is still deleted.
    ctx.on_cleanup(lambda n=over_limit: _delete_if_present(cfn, n))
    over_values = _values(_LIMIT + 1, salt)
    got = _refusal(
        lambda: cfn.create_stack(
            StackName=over_limit,
            TemplateBody=_template(_LIMIT + 1),
            Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in over_values.items()],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert got == (
        "ValidationError",
        f"Template format error: Parameter count {_LIMIT + 1} is greater than max allowed {_LIMIT}",
    ), f"201 parameters were answered {got!r}"

    absent = _refusal(lambda: cfn.describe_stacks(StackName=over_limit))
    assert absent == ("ValidationError", f"Stack with id {over_limit} does not exist"), (
        f"after the refused create, DescribeStacks answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
