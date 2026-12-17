"""deploy-appflow-connector-profile-connector-type-change-replacement-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appflow-connector-profile-connector-type-change-replacement-rejected"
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

# AppFlow asks the function for the connector's configuration when the connector registers and
# when a profile is created; one answer serves both requests.
_FUNCTION_SOURCE = """
def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": "sim2real-check",
        "connectorName": "sim2real-profile-target",
        "connectorVersion": "1.0",
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v1"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""


def _template(function, label, profile, connector_type, user):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FunctionRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
            }},
            "TargetFunction": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["FunctionRole", "Arn"]},
                "Code": {"ZipFile": _FUNCTION_SOURCE},
            }},
            "InvokeGrant": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "TargetFunction"},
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
                        "Lambda": {"LambdaArn": {"Fn::GetAtt": ["TargetFunction", "Arn"]}},
                    },
                },
            },
            "Profile": {"Type": "AWS::AppFlow::ConnectorProfile", "Properties": {
                "ConnectorProfileName": profile,
                "ConnectorType": connector_type,
                "ConnectorLabel": {"Ref": "Registration"},
                "ConnectionMode": "Public",
                "ConnectorProfileConfig": {
                    "ConnectorProfileProperties": {"CustomConnector": {}},
                    "ConnectorProfileCredentials": {"CustomConnector": {
                        "AuthenticationType": "BASIC",
                        "Basic": {"Username": user, "Password": user},
                    }},
                },
            }},
        },
        "Outputs": {
            "ProfileArn": {"Value": {"Fn::GetAtt": ["Profile", "ConnectorProfileArn"]}},
        },
    })


def _profiles(appflow, name):
    """Every DescribeConnectorProfiles entry, all pages, named ``name``."""
    found, token = [], None
    while True:
        kw = {"connectorProfileNames": [name]}
        if token:
            kw["nextToken"] = token
        page = appflow.describe_connector_profiles(**kw)
        found += [p for p in page["connectorProfileDetails"]
                  if p.get("connectorProfileName") == name]
        token = page.get("nextToken")
        if not token:
            return found


def _profile_change(cf, stack_id, name, template):
    """Create an UPDATE change set, wait for it, and return the Profile's ResourceChange."""
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
        TemplateBody=template, Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
               lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {name} ended {cs['Status']!r}"
    rows = [c["ResourceChange"] for c in cs["Changes"]]
    assert [r["LogicalResourceId"] for r in rows] == ["Profile"], (
        f"change set {name} touches {[r['LogicalResourceId'] for r in rows]!r}"
    )
    return cs_id, rows[0]


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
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
    """ConnectorType on a CloudFormation AppFlow connector profile is create-only.

    A change set changing it plans a replacement while a credentials change plans an in-place
    update; executing the replacement fails on the profile, rolls back and leaves it as is.
    """
    cf = ctx.client("cloudformation")
    appflow = ctx.client("appflow")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-afprof-")
    function = ctx.unique_name("sim2real-xsvc-afprof-fn-")
    label = ctx.unique_name("sim2real-afprof-")
    profile = ctx.unique_name("sim2real-afprof-p-")
    user_one, user_two = ctx.unique_name("u1-"), ctx.unique_name("u2-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    stack_id = create_stack(
        ctx, cf, stack, _template(function, label, profile, "CustomConnector", user_one),
        Capabilities=["CAPABILITY_IAM"],
    )
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    arn = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    before = until(lambda: _profiles(appflow, profile), bool)
    got = [(p.get("connectorProfileArn"), p.get("connectorType"), p.get("connectorLabel"))
           for p in before]
    assert got == [(arn, "CustomConnector", label)], f"DescribeConnectorProfiles read {got!r}"

    # Control: a change to the credentials alone is planned in place.
    _, control = _profile_change(
        cf, stack_id, "sim2real-credentials",
        _template(function, label, profile, "CustomConnector", user_two),
    )
    got = (control["Action"], control["Replacement"])
    assert got == ("Modify", "False"), f"credentials change planned {got!r}"

    # The create-only property: the same profile under another connector type is a replacement.
    type_cs, change = _profile_change(
        cf, stack_id, "sim2real-connector-type",
        _template(function, label, profile, "Salesforce", user_one),
    )
    got = (change["Action"], change["Replacement"])
    assert got == ("Modify", "True"), f"ConnectorType change planned {got!r}"
    recreation = sorted(
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in change["Details"] if d["Target"].get("Attribute") == "Properties"
    )
    assert recreation == [("ConnectorType", "Always")], (
        f"ConnectorType change details {recreation!r}"
    )

    # Executing the replacement fails on the profile alone, the stack rolls back, and AppFlow
    # still holds the original profile.
    cf.execute_change_set(ChangeSetName=type_cs)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"replacing update ended {status!r}"
    failed = [r for r in decisive_rows(stack_events(cf, stack_id))
              if r[1] == "UPDATE_FAILED"]
    assert failed == [("Profile", "UPDATE_FAILED")], f"failed rows {failed!r}"
    after = until(lambda: _profiles(appflow, profile), bool)
    got = [(p.get("connectorProfileArn"), p.get("connectorType"), p.get("connectorLabel"),
            p.get("createdAt")) for p in after]
    want = [(arn, "CustomConnector", label, before[0].get("createdAt"))]
    assert got == want, f"after the rollback DescribeConnectorProfiles read {got!r}, want {want!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: _profiles(appflow, profile), lambda r: r == [])
    assert gone == [], f"DescribeConnectorProfiles still lists {profile!r}: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
