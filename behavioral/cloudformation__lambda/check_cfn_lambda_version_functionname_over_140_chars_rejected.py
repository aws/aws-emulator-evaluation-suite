"""cfn-lambda-version-functionname-over-140-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-version-functionname-over-140-chars-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED_STACK = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "REVIEW_IN_PROGRESS",
})
_HANDLER = "def handler(event, context):\n    return {'answer': 42}\n"


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cfn, stack_id: str, accept, budget_s: float = 420.0) -> str:
    """Poll the stack by id every 3 s until its status is in ``accept``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cfn, stack_id)
        if status in accept:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status not in _SETTLED_STACK:
        _await_stack(cfn, stack_id, _SETTLED_STACK)
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _propose(ctx, cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; the stack's delete is registered at once."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _remove_stack(cfn, sid))
    return resp["Id"]


def _settle_change_set(cfn, cs_arn: str, budget_s: float = 180.0) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_arn: str) -> list:
    """``(logical id, path, status, failure mode)`` of each VALIDATION_ERROR event, sorted."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_arn):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ValidationPath"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode")))
    return sorted(rows)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _template(function_name: str) -> str:
    """A lone AWS::Lambda::Version naming ``function_name`` literally."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Ver": {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": function_name, "Description": "length probe"}},
        },
    })


def _padded(prefix: str, length: int) -> str:
    """``prefix`` extended with '0' to exactly ``length`` characters of the name alphabet."""
    assert len(prefix) < length, f"prefix {prefix!r} is already {len(prefix)} characters"
    return prefix + "0" * (length - len(prefix))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set whose AWS::Lambda::Version FunctionName is 141 characters fails schema validation
    at that path with no changes, while the 140-character twin passes validation and proposes
    adding the version; Lambda holds no function under the refused name.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    at_limit = _padded(ctx.unique_name("sim2real-xsvc-vername-"), 140)
    too_long = at_limit + "1"
    assert (len(at_limit), len(too_long)) == (140, 141)

    bad_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-vername-bad-"), _template(too_long))
    good_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-vername-ok-"), _template(at_limit))

    bad = _settle_change_set(cfn, bad_cs)
    assert bad["Status"] == "FAILED", f"141-character FunctionName change set ended {bad['Status']!r}"
    assert bad["ExecutionStatus"] == "UNAVAILABLE", (
        f"failed change set has ExecutionStatus {bad['ExecutionStatus']!r}, expected UNAVAILABLE"
    )
    errors = _validation_errors(cfn, bad_cs)
    want = [("Ver", "/Resources/Ver/Properties/FunctionName", "FAILED", "FAIL")]
    assert errors == want, f"VALIDATION_ERROR events: expected {want!r}, got {errors!r}"

    good = _settle_change_set(cfn, good_cs)
    assert good["Status"] == "CREATE_COMPLETE", (
        f"140-character FunctionName change set ended {good['Status']!r}"
    )
    assert good["ExecutionStatus"] == "AVAILABLE", (
        f"the 140-character twin has ExecutionStatus {good['ExecutionStatus']!r}, expected AVAILABLE"
    )
    assert _validation_errors(cfn, good_cs) == [], "the 140-character twin failed validation"
    proposed = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
                 c["ResourceChange"]["ResourceType"]) for c in good["Changes"]]
    assert proposed == [("Add", "Ver", "AWS::Lambda::Version")], (
        f"the 140-character twin proposes {proposed!r}"
    )

    # The name the refused template carried resolves to no function in Lambda.
    partition = bad["StackId"].split(":")[1]
    missing_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{too_long}"
    absent = _refusal(lambda: lam.get_function(FunctionName=too_long))
    assert absent == ("ResourceNotFoundException", f"Function not found: {missing_arn}"), (
        f"Lambda answered the 141-character name with {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
