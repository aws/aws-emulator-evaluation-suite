"""deploy-appflow-custom-connector-lambda-registration-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appflow-custom-connector-lambda-registration-round-trip-and-delete"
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


# ---- Check-specific: the template, then run(). ----

# The connector function answers AppFlow's configuration request with a fixed capability set and
# the owner, name and version it reads from its environment.
_CONNECTOR_CODE = """
import os


def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": os.environ["OWNER"],
        "connectorName": os.environ["DISPLAY_NAME"],
        "connectorVersion": os.environ["BUILD"],
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v2"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""

_OWNER = "sim2real-fidelity"
_DISPLAY_NAME = "sim2real-echo-source"


def _template(label, function, build, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
            }},
            "ConnectorFn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "Code": {"ZipFile": _CONNECTOR_CODE},
                "Environment": {"Variables": {
                    "OWNER": _OWNER, "DISPLAY_NAME": _DISPLAY_NAME, "BUILD": build,
                }},
            }},
            "AppFlowInvoke": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "ConnectorFn"},
                "Action": "lambda:InvokeFunction",
                "Principal": "appflow.amazonaws.com",
                "SourceAccount": {"Ref": "AWS::AccountId"},
            }},
            "Connector": {
                "Type": "AWS::AppFlow::Connector",
                "DependsOn": ["AppFlowInvoke", "ConnectorFn"],
                "Properties": {
                    "ConnectorLabel": label,
                    "ConnectorProvisioningType": "LAMBDA",
                    "ConnectorProvisioningConfig": {
                        "Lambda": {"LambdaArn": {"Fn::GetAtt": ["ConnectorFn", "Arn"]}},
                    },
                    "Description": description,
                },
            },
        },
        "Outputs": {
            "ConnectorRef": {"Value": {"Ref": "Connector"}},
            "ConnectorArn": {"Value": {"Fn::GetAtt": ["Connector", "ConnectorArn"]}},
            "FunctionArn": {"Value": {"Fn::GetAtt": ["ConnectorFn", "Arn"]}},
        },
    })


def _listed_custom(appflow, label):
    """Every ListConnectors entry, all pages, whose connectorLabel is ``label``."""
    found, token = [], None
    while True:
        page = appflow.list_connectors(**({"nextToken": token} if token else {}))
        found += [c for c in page["connectors"] if c.get("connectorLabel") == label]
        token = page.get("nextToken")
        if not token:
            return found


def _describe(appflow, label):
    return appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=label
    )["connectorConfiguration"]


def _refusal(fn, label):
    """``(code, message)`` of the ClientError ``fn()`` raises, ``label`` shown as ``<label>``.

    The run picks the label, so it is masked to keep the graded message free of run data.
    """
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message")
        if isinstance(message, str):
            message = message.replace(label, "<label>")
        return exc.response["Error"].get("Code"), message
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation custom connector registers through its Lambda and reads back via AppFlow.

    DescribeConnector carries the template's label, description and Lambda plus what the Lambda
    answered; an in-place update changes them on the same ARN, and deleting the stack unregisters it.
    """
    cf = ctx.client("cloudformation")
    appflow = ctx.client("appflow")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-afconn-")
    label = ctx.unique_name("sim2real-afconn-")
    function = ctx.unique_name("sim2real-afconn-fn-")
    build_one, build_two = ctx.unique_name("b1-"), ctx.unique_name("b2-")

    # AppFlow invokes the function; its log group, should one appear, goes after the stack.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    stack_id = create_stack(ctx, cf, stack, _template(label, function, build_one, "first issue"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:appflow:{ctx.region}:{ctx.account}:connector/{label}"

    # Ref against the independent, paginated list; the GetAtt against the service's ARN.
    listed = until(lambda: _listed_custom(appflow, label), bool)
    assert [
        (c.get("connectorType"), c.get("connectorVersion"), c.get("connectorDescription"))
        for c in listed
    ] == [("CustomConnector", build_one, "first issue")], (
        f"ListConnectors for {label!r} found {listed!r}"
    )
    assert out["ConnectorRef"] == label, f"Ref {out['ConnectorRef']!r} != label {label!r}"
    assert out["ConnectorArn"] == arn, f"GetAtt ConnectorArn {out['ConnectorArn']!r} != {arn!r}"

    conf = _describe(appflow, label)
    # DescribeConnector spells the custom connector type in upper case, unlike ListConnectors.
    provisioning = {"lambda": {"lambdaArn": out["FunctionArn"]}}
    got = {k: conf.get(k) for k in (
        "connectorType", "connectorLabel", "connectorDescription",
        "connectorProvisioningType", "connectorProvisioningConfig",
        "connectorOwner", "connectorName", "connectorVersion", "connectorModes",
        "supportedApiVersions",
    )}
    want = {
        "connectorType": "CUSTOMCONNECTOR", "connectorLabel": label,
        "connectorDescription": "first issue", "connectorProvisioningType": "LAMBDA",
        "connectorProvisioningConfig": provisioning,
        "connectorOwner": _OWNER, "connectorName": _DISPLAY_NAME, "connectorVersion": build_one,
        "connectorModes": ["SOURCE"], "supportedApiVersions": ["v2"],
    }
    assert got == want, f"DescribeConnector read {got!r}, expected {want!r}"

    # In place: a new description and a function answering a new version, on the same connector.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(label, function, build_two, "second issue"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: _describe(appflow, label),
                  lambda c: c.get("connectorDescription") == "second issue")
    got = {k: after.get(k) for k in (
        "connectorLabel", "connectorDescription", "connectorProvisioningConfig",
        "connectorVersion", "registeredAt",
    )}
    want = {"connectorLabel": label, "connectorDescription": "second issue",
            "connectorProvisioningConfig": provisioning, "connectorVersion": build_two,
            "registeredAt": conf["registeredAt"]}
    assert got == want, f"after the update DescribeConnector read {got!r}, expected {want!r}"
    # The update keeps the physical id and ARN: no replacement under a new identity.
    out_after = stack_outputs(cf, stack_id)
    got = {k: out_after.get(k) for k in ("ConnectorRef", "ConnectorArn", "FunctionArn")}
    want = {"ConnectorRef": out["ConnectorRef"], "ConnectorArn": arn,
            "FunctionArn": out["FunctionArn"]}
    assert got == want, f"stack outputs after the update {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: _describe(appflow, label))
    got = _refusal(lambda: _describe(appflow, label), label)
    want = ("ResourceNotFoundException", "Connector with label <label> not found.")
    assert got == want, f"DescribeConnector after the stack delete: {got!r}, expected {want!r}"
    gone = until(lambda: _listed_custom(appflow, label), lambda r: r == [])
    assert gone == [], f"ListConnectors still lists {label!r}: {gone!r}"
    got = _refusal(lambda: appflow.unregister_connector(connectorLabel=label), label)
    want = ("ResourceNotFoundException", "Connector with Label <label> does not exist")
    assert got == want, f"UnregisterConnector of the deleted label: {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
