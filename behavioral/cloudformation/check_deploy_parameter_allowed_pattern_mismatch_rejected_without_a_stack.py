"""deploy-parameter-allowed-pattern-mismatch-rejected-without-a-stack."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-parameter-allowed-pattern-mismatch-rejected-without-a-stack"
GROUP = "deploy"
SERVICES = ["cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def _expect_error(fn, want, undo=None):
    """Assert ``fn()`` raises exactly ``want``, a ``(code, message)`` pair.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {want[0]} but the call succeeded: {result!r}")


# Each pattern with a value it matches.
_PATTERNS = (
    (r"^\w{1,64}$", "valid_name1"),
    (r"^\w\w$", "a1"),
    (r"^[a-z]{1,1000}$", "lower"),
    (r"^\d{1,64}$", "12345"),
    (r"^(\w{1,100}-){1,10}\w{1,100}$", "alpha-beta-gamma"),
)
_BAD_VALUE = "has space!"


def _template(pattern):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Name": {"Type": "String", "AllowedPattern": pattern}},
        "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"NameEcho": {"Value": {"Ref": "Name"}}},
    })


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a String parameter value that misses its AllowedPattern, synchronously,
    with ValidationError naming the parameter and pattern, and creates no stack; under each pattern
    a matching value deploys and the parameter reads back.
    """
    cf = ctx.client("cloudformation")

    # Positive controls: every pattern with a value it matches.
    good_ids = []
    for pattern, value in _PATTERNS:
        good = ctx.unique_name("sim2real-cfnpat-ok-")
        good_ids.append((pattern, value, create_stack(
            ctx, cf, good, _template(pattern),
            Parameters=[{"ParameterKey": "Name", "ParameterValue": value}])))
    for pattern, value, good_id in good_ids:
        status = wait_stack(cf, good_id, timeout_s=max(60.0, min(300.0, (ctx.time_left() or 900.0) - 180)))
        assert status == "CREATE_COMPLETE", f"{value!r} under {pattern}: stack ended {status!r}"
        stack = cf.describe_stacks(StackName=good_id)["Stacks"][0]
        params = {p["ParameterKey"]: p["ParameterValue"] for p in stack.get("Parameters", [])}
        assert params == {"Name": value}, f"{pattern}: stored parameters {params!r}"
        outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
        assert outputs == {"NameEcho": value}, f"{pattern}: outputs {outputs!r}"

    for pattern, _ in _PATTERNS:
        name = ctx.unique_name("sim2real-cfnpat-bad-")

        def undo(result, name=name):
            ctx.on_cleanup(lambda: delete_stack_named(cf, name, result["StackId"]))

        _expect_error(
            lambda name=name, pattern=pattern: cf.create_stack(
                StackName=name, TemplateBody=_template(pattern),
                Parameters=[{"ParameterKey": "Name", "ParameterValue": _BAD_VALUE}],
                Tags=[{"Key": "sim2real", "Value": name}],
            ),
            ("ValidationError", f"Parameter 'Name' must match pattern {pattern}"),
            undo=undo,
        )
        # The refusal left no stack behind under that name.
        _expect_error(lambda name=name: cf.describe_stacks(StackName=name),
                      ("ValidationError", f"Stack with id {name} does not exist"))

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
