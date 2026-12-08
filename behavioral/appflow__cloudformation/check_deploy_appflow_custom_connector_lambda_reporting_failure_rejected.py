"""deploy-appflow-custom-connector-lambda-reporting-failure-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appflow-custom-connector-lambda-reporting-failure-rejected"
GROUP = "deploy"
SERVICES = ["appflow", "cloudformation"]

# ---- CloudFormation helpers ----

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


def expect_error(fn, code, message, undo=None, account="", names=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, the message read through ``masked``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message")
        if isinstance(text, str) and account:
            text = masked(text, account, *names)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

# The connector function answers AppFlow's configuration request with a source capability set, or,
# when VERDICT is "refuse", with a failed answer carrying the error REFUSAL names.
_CONNECTOR_CODE = """
import os


def handler(event, context):
    identity = {
        "connectorOwner": "sim2real-fidelity",
        "connectorName": "sim2real-verdict-probe",
        "connectorVersion": "1",
    }
    if os.environ["VERDICT"] == "refuse":
        return dict(identity, isSuccess=False, errorDetails={
            "errorCode": "InvalidArgument", "errorMessage": os.environ["REFUSAL"],
        })
    return dict(identity, **{
        "isSuccess": True,
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v1"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    })
"""

_REFUSAL = "this connector declines registration in its configuration answer"

# The handler relays the function's error message and code; <name> masks a name the run chose.
_REJECTED = (
    "Error while communicating to connector: The request failed because the service  <name> "
    f"returned the following error: Details: {_REFUSAL}, ErrorCode: InvalidArgument. "
    "(Service: Appflow, Status Code: 400, Request ID: <id>)",
    "GeneralServiceException",
)


def _template(label, function, verdict, refusal):
    """Role, function and connector; ``verdict`` decides how the function answers AppFlow."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
            }},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["FnRole", "Arn"]},
                "Code": {"ZipFile": _CONNECTOR_CODE},
                "Environment": {"Variables": {"VERDICT": verdict, "REFUSAL": refusal}},
            }},
            "InvokeGrant": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "Fn"},
                "Action": "lambda:InvokeFunction",
                "Principal": "appflow.amazonaws.com",
                "SourceAccount": {"Ref": "AWS::AccountId"},
            }},
            "Registration": {
                "Type": "AWS::AppFlow::Connector",
                "DependsOn": ["InvokeGrant"],
                "Properties": {
                    "ConnectorLabel": label,
                    "ConnectorProvisioningType": "LAMBDA",
                    "ConnectorProvisioningConfig": {
                        "Lambda": {"LambdaArn": {"Fn::GetAtt": ["Fn", "Arn"]}},
                    },
                },
            },
        },
    })


def _labels_listed(appflow, label):
    """The connectorLabel of every ListConnectors entry, all pages, equal to ``label``."""
    hits, token = [], None
    while True:
        page = appflow.list_connectors(**({"nextToken": token} if token else {}))
        hits += [c["connectorLabel"] for c in page["connectors"]
                 if c.get("connectorLabel") == label]
        token = page.get("nextToken")
        if not token:
            return hits


def _registration(appflow, label):
    return appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=label
    )["connectorConfiguration"]


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom connector whose Lambda answers its configuration request with a failure is refused.

    The handler reason carries the Lambda's error, the stack rolls back and no connector exists,
    while the same template whose Lambda answers with a configuration registers.
    """
    cf = ctx.client("cloudformation")
    appflow = ctx.client("appflow")
    logs = ctx.client("logs")
    good_label = ctx.unique_name("sim2real-afverdict-ok-")
    bad_label = ctx.unique_name("sim2real-afverdict-no-")
    good_fn = ctx.unique_name("sim2real-afverdict-okfn-")
    bad_fn = ctx.unique_name("sim2real-afverdict-nofn-")

    # Twin control: the identical template whose function answers with a configuration registers.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good_fn}"))
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-afverdict-ok-"),
                           _template(good_label, good_fn, "answer", _REFUSAL),
                           Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    conf = _registration(appflow, good_label)
    seen = (conf.get("connectorLabel"), conf.get("connectorName"))
    assert seen == (good_label, "sim2real-verdict-probe"), f"control connector reads {seen!r}"

    # The one break: the function answers the configuration request with a failure.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{bad_fn}"))
    bad_stack = ctx.unique_name("sim2real-xsvc-afverdict-no-")
    bad_id = create_stack(ctx, cf, bad_stack,
                          _template(bad_label, bad_fn, "refuse", _REFUSAL),
                          Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack whose connector refuses ended {status!r}: "
        f"{decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Registration")
    got = handler_reason(reason, ctx.account, bad_label, bad_fn, bad_stack)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Nothing was registered under the refused label, by read and by list.
    expect_error(lambda: _registration(appflow, bad_label), "ResourceNotFoundException",
                 "Connector with label <name> not found.",
                 account=ctx.account, names=(bad_label,))
    listed = _labels_listed(appflow, bad_label)
    assert listed == [], f"the refused label is listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
