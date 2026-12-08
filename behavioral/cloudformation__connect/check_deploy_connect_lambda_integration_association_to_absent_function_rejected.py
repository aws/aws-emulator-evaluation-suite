"""deploy-connect-lambda-integration-association-to-absent-function-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-lambda-integration-association-to-absent-function-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation and Connect helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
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
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def masked_error(fn, *run_values):
    """``(code, message)`` of the ClientError ``fn()`` raises, each run value read as ``<id>``.

    A call that succeeds fails here, so a refusal is never read from a success.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(run_values, key=len, reverse=True):
            text = text.replace(value, "<id>")
        return exc.response["Error"].get("Code"), text
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_HANDLER_CODE = "def handler(event, context):\n    return {\"queue\": \"billing\"}\n"
_REJECTED = ("Specified resource not found", "NotFound")
# The SDK's own wrapper the handler appends after the service message (read after masking, so the
# attempt count is already "<n>"); it is not graded.
_SDK_WRAPPER = re.compile(r" \(Service: [^()]*\)(?: \(SDK Attempt Count: [^()]*\))?$")


def _base_template(alias, role_name, function_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Center": {
                "Type": "AWS::Connect::Instance",
                "Properties": {
                    "IdentityManagementType": "CONNECT_MANAGED",
                    "InstanceAlias": alias,
                    "Attributes": {"InboundCalls": False, "OutboundCalls": False},
                },
            },
            "LookupRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": role_name,
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}],
                    },
                },
            },
            "Lookup": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.12",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["LookupRole", "Arn"]},
                    "Code": {"ZipFile": _HANDLER_CODE},
                },
            },
        },
        "Outputs": {
            "CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}},
            "LookupArn": {"Value": {"Fn::GetAtt": ["Lookup", "Arn"]}},
        },
    })


def _link_template(instance_arn, function_arn):
    """Only the association, on an existing instance: the one property under test is the ARN."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Link": {
                "Type": "AWS::Connect::IntegrationAssociation",
                "Properties": {
                    "InstanceId": instance_arn,
                    "IntegrationType": "LAMBDA_FUNCTION",
                    "IntegrationArn": function_arn,
                },
            },
        },
        "Outputs": {"LinkId": {"Value": {"Fn::GetAtt": ["Link", "IntegrationAssociationId"]}}},
    })


def _functions(connect, instance_id):
    return sorted(paginate(connect, "list_lambda_functions", "LambdaFunctions",
                           InstanceId=instance_id))


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lambda integration association naming an absent function is refused.

    The handler's refusal rolls the stack back with no Lambda entry on the instance,
    while the same association template naming a real function in that instance deploys.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-ianx-")
    role_name = ctx.unique_name("sim2real-ian-role-")
    function_name = ctx.unique_name("sim2real-ian-fn-")
    absent_name = ctx.unique_name("sim2real-ian-absent-")

    base_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnian-base-"),
                           _base_template(alias, role_name, function_name),
                           Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cfn, base_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"base stack ended {status!r}: {decisive_rows(stack_events(cfn, base_id))!r}"
    )
    base = stack_outputs(cfn, base_id)
    instance_arn, function_arn = base["CenterArn"], base["LookupArn"]
    instance_id = instance_arn.rsplit("/", 1)[1]
    absent_arn = function_arn.rsplit(":", 1)[0] + ":" + absent_name

    # Positive control: the same association template, its ARN naming the real function.
    good_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnian-good-"),
                           _link_template(instance_arn, function_arn))
    status = wait_stack(cfn, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, good_id))!r}"
    )
    good_link = stack_outputs(cfn, good_id)["LinkId"]
    assert good_link == f"{instance_arn}|LAMBDA_FUNCTION|{function_arn}", f"control id {good_link!r}"
    functions = until(lambda: _functions(connect, instance_id), bool)
    assert functions == [function_arn], f"control association lists functions {functions!r}"

    bad_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnian-bad-"),
                          _link_template(instance_arn, absent_arn))
    status = wait_stack(cfn, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"absent-function stack ended {status!r}"
    rows = validation_rows(cf=cfn, stack_id=bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cfn, bad_id), "Link")
    message, code = handler_reason(reason, ctx.account, absent_name, alias)
    got = (_SDK_WRAPPER.sub("", message), code)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refusal left nothing on the instance: only the control's function is listed.
    functions = _functions(connect, instance_id)
    assert functions == [function_arn], f"after the refusal ListLambdaFunctions {functions!r}"

    # Child stacks before the instance's own, inside the check's budget.
    for child in (bad_id, good_id, base_id):
        delete_stack(cfn, child)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    got = masked_error(lambda: connect.describe_instance(InstanceId=instance_id), instance_id)
    assert got == ("ResourceNotFoundException", "Instance <id> not found"), (
        f"DescribeInstance after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
