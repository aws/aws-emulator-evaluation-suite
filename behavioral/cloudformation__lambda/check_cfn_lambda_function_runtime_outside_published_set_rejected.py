"""cfn-lambda-function-runtime-outside-published-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-runtime-outside-published-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_BAD_RUNTIME = "nodejs99.x"
_GOOD_RUNTIME = "python3.13"
_HANDLER_ERROR_CODE = "InvalidRequest"
# The reason quotes Lambda's whole runtime enum between these two fixed parts; the enum
# grows as runtimes launch, so only its membership of the two runtimes used here is pinned.
_REASON_PREFIX = (
    'Resource handler returned message: "1 validation error detected: '
    f"Value '{_BAD_RUNTIME}' at 'runtime' failed to satisfy constraint: Member must satisfy "
    "enum value set: ["
)
_REASON_SUFFIX = (
    "] or be a valid ARN "
    '(Service: Lambda, Status Code: 400, Request ID: <redacted>) (SDK Attempt Count: 1)" '
    f"(RequestToken: <redacted>, HandlerErrorCode: {_HANDLER_ERROR_CODE})"
)
_RUNTIME_ID = re.compile(r"[a-z][a-z0-9.]*[0-9x]")

_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _template(function_name: str, runtime: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": _TRUST_POLICY},
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": runtime,
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": "def handler(event, context):\n    return 1\n"},
                },
            },
        },
    })


def _mask_handler_reason(reason: str) -> str:
    """``reason`` with its per-call Request ID and RequestToken replaced by fixed placeholders."""
    reason = re.sub(r"Request ID: [0-9a-f-]+", "Request ID: <redacted>", reason)
    reason = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <redacted>", reason)
    return reason


def _wait_stack(cfn, stack_name: str, *, timeout_s: float = 300.0, interval_s: float = 3.0) -> str:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        time.sleep(interval_s)
    raise AssertionError(f"stack {stack_name} still {status!r} after {timeout_s:.0f}s")


def _create_failed_reason(cfn, stack_name: str, logical_id: str) -> str:
    events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "CREATE_FAILED"]
    assert len(rows) == 1, f"expected exactly one CREATE_FAILED row for {logical_id}, got {rows!r}"
    return rows[0]


def _delete_stack_and_wait(cfn, stack_name: str, *, timeout_s: float = 300.0) -> None:
    try:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return
        raise
    if status.endswith("_IN_PROGRESS"):
        _wait_stack(cfn, stack_name, timeout_s=timeout_s)
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return
            raise
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack_name} entered DELETE_FAILED")
        time.sleep(3)
    raise AssertionError(f"stack {stack_name} was not deleted within {timeout_s:.0f}s")


def expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Function naming a Runtime outside the published enum fails stack create
    with a CREATE_FAILED reason quoting Lambda's enum validation error, and Lambda never creates
    the function, while the same template with a published Runtime creates it."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn_name = ctx.unique_name("sim2real-cfnrt-fn-bad-")
    bad_stack = ctx.unique_name("sim2real-cfnrt-stk-bad-")
    cfn.create_stack(
        StackName=bad_stack,
        TemplateBody=_template(bad_fn_name, _BAD_RUNTIME),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack_and_wait(cfn, bad_stack))

    good_fn_name = ctx.unique_name("sim2real-cfnrt-fn-good-")
    good_stack = ctx.unique_name("sim2real-cfnrt-stk-good-")
    cfn.create_stack(
        StackName=good_stack,
        TemplateBody=_template(good_fn_name, _GOOD_RUNTIME),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack_and_wait(cfn, good_stack))

    bad_status = _wait_stack(cfn, bad_stack)
    assert bad_status == "ROLLBACK_COMPLETE", (
        f"expected ROLLBACK_COMPLETE for a Runtime outside the published set, got {bad_status!r}"
    )
    reason = _create_failed_reason(cfn, bad_stack, "Fn")
    masked = _mask_handler_reason(reason)
    assert masked.startswith(_REASON_PREFIX) and masked.endswith(_REASON_SUFFIX), (
        f"unexpected CREATE_FAILED reason for the Fn resource:\n  got:    {masked!r}\n"
        f"  wanted: {_REASON_PREFIX!r} <runtime enum> {_REASON_SUFFIX!r}"
    )
    enum_members = masked[len(_REASON_PREFIX):-len(_REASON_SUFFIX)].split(", ")
    malformed = [m for m in enum_members if not _RUNTIME_ID.fullmatch(m)]
    assert not malformed, f"the quoted runtime enum holds non-runtime entries {malformed!r}"
    assert len(set(enum_members)) == len(enum_members), (
        f"the quoted runtime enum repeats an entry: {enum_members!r}"
    )
    assert _GOOD_RUNTIME in enum_members, (
        f"the quoted runtime enum omits the published {_GOOD_RUNTIME!r}: {enum_members!r}"
    )
    assert _BAD_RUNTIME not in enum_members, (
        f"the quoted runtime enum lists the refused {_BAD_RUNTIME!r}: {enum_members!r}"
    )

    want_code, want_message = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn_name}",
    )
    expect_error(lambda: lam.get_function(FunctionName=bad_fn_name), want_code, want_message)

    good_status = _wait_stack(cfn, good_stack)
    assert good_status == "CREATE_COMPLETE", (
        f"expected the positive control (a published Runtime) to reach CREATE_COMPLETE, "
        f"got {good_status!r}"
    )
    conf = lam.get_function_configuration(FunctionName=good_fn_name)
    assert conf["Runtime"] == _GOOD_RUNTIME, (
        f"expected the positive control's Runtime {_GOOD_RUNTIME!r}, got {conf['Runtime']!r}"
    )
    assert conf["State"] == "Active", (
        f"expected the positive control's function State Active, got {conf['State']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
