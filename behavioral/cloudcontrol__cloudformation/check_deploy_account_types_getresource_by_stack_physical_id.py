"""deploy-account-types-getresource-by-stack-physical-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-account-types-getresource-by-stack-physical-id"
GROUP = "deploy"
SERVICES = ["cloudcontrol", "cloudformation"]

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

_NAMED = ("Role", "Policy", "Rule", "Group", "Filter", "Dashboard", "Alarm", "Composite", "IpSet",
          "Document", "Association")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PATTERN = {"source": ["com.example.orders"]}
_BODY = {"widgets": [{"type": "text", "x": 0, "y": 0, "width": 6, "height": 2,
                      "properties": {"markdown": "orders"}}]}
_ADDRESSES = ["10.20.30.0/24"]


def _template(n):
    doc = {"schemaVersion": "2.2", "description": "Prints a fixed line.",
           "mainSteps": [{"action": "aws:runShellScript", "name": "print",
                          "inputs": {"runCommand": ["echo ready"]}}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": n["Role"], "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole"}]}}},
            "RolePolicy": {"Type": "AWS::IAM::Policy", "Properties": {
                "PolicyName": n["Policy"], "Roles": [{"Ref": "Role"}], "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "logs:PutLogEvents",
                        "Resource": {"Fn::GetAtt": ["Group", "Arn"]}}]}}},
            "Key": {"Type": "AWS::KMS::Key", "Properties": {
                "Description": "stack key", "PendingWindowInDays": 7, "KeyPolicy": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "kms:*", "Resource": "*", "Principal": {
                            "AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    }]}}},
            "Rule": {"Type": "AWS::Events::Rule", "Properties": {
                "Name": n["Rule"], "State": "DISABLED",
                "EventPattern": _PATTERN}},
            "Group": {"Type": "AWS::Logs::LogGroup", "Properties": {
                "LogGroupName": n["Group"], "RetentionInDays": 1}},
            "Filter": {"Type": "AWS::Logs::MetricFilter", "Properties": {
                "FilterName": n["Filter"], "LogGroupName": {"Ref": "Group"},
                "FilterPattern": "ERROR", "MetricTransformations": [{
                    "MetricName": "Errors", "MetricNamespace": n["Filter"], "MetricValue": "1"}]}},
            "Dashboard": {"Type": "AWS::CloudWatch::Dashboard", "Properties": {
                "DashboardName": n["Dashboard"], "DashboardBody": json.dumps(_BODY)}},
            "Alarm": {"Type": "AWS::CloudWatch::Alarm", "Properties": {
                "AlarmName": n["Alarm"], "Namespace": n["Filter"], "MetricName": "Errors",
                "Statistic": "Sum", "Period": 60, "EvaluationPeriods": 1, "Threshold": 1,
                "ComparisonOperator": "GreaterThanOrEqualToThreshold", "ActionsEnabled": False}},
            "Composite": {"Type": "AWS::CloudWatch::CompositeAlarm", "Properties": {
                "AlarmName": n["Composite"], "ActionsEnabled": False,
                "AlarmRule": {"Fn::Sub": 'ALARM("${Alarm}")'}}},
            "IpSet": {"Type": "AWS::WAFv2::IPSet", "Properties": {
                "Name": n["IpSet"], "Scope": "REGIONAL", "IPAddressVersion": "IPV4",
                "Addresses": _ADDRESSES}},
            "Document": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": n["Document"], "DocumentType": "Command", "Content": doc}},
            "Association": {"Type": "AWS::SSM::Association", "Properties": {
                "Name": {"Ref": "Document"}, "AssociationName": n["Association"],
                "Targets": [{"Key": "tag:sim2real-target", "Values": [n["Association"]]}]}},
        },
        "Outputs": {
            "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
            "KeyArn": {"Value": {"Fn::GetAtt": ["Key", "Arn"]}},
            "RuleArn": {"Value": {"Fn::GetAtt": ["Rule", "Arn"]}},
            "IpSetId": {"Value": {"Fn::GetAtt": ["IpSet", "Id"]}},
            "IpSetArn": {"Value": {"Fn::GetAtt": ["IpSet", "Arn"]}},
            "AssociationId": {"Value": {"Fn::GetAtt": ["Association", "AssociationId"]}},
            "CompositeArn": {"Value": {"Fn::GetAtt": ["Composite", "Arn"]}},
        },
    })


def _get(cc, type_name, identifier):
    """``("returned", identifier, properties)`` or ``(code, message, None)`` from GetResource."""
    try:
        desc = cc.get_resource(TypeName=type_name, Identifier=identifier)["ResourceDescription"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), None
    return "returned", desc["Identifier"], json.loads(desc["Properties"])


def _returned(cc, type_name, identifier):
    """GetResource's ``(Identifier, Properties)``; a refusal fails naming its code and message."""
    code, detail, props = _get(cc, type_name, identifier)
    assert code == "returned", f"GetResource {type_name} refused: {code!r} {detail!r}"
    return detail, props


def _gone(cc, type_name, identifier, timeout_s):
    """Poll GetResource every 2 s until it refuses; return ``(code, message)``."""
    deadline = time.monotonic() + timeout_s
    while True:
        code, detail, _ = _get(cc, type_name, identifier)
        if code != "returned":
            return code, detail
        if time.monotonic() > deadline:
            raise AssertionError(f"{type_name} still returned {timeout_s:.0f}s after delete")
        time.sleep(2)


def _tags(props):
    return {t["Key"]: t["Value"] for t in props.get("Tags", [])}


def _refused(got, code, fragment, what):
    """Assert a GetResource refusal carries ``code`` and a message containing ``fragment``."""
    assert got[0] == code and fragment in got[1], (
        f"GetResource of {what} answered {got!r}, expected {code} with {fragment!r}")


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """IAM, KMS, Events, Logs, CloudWatch, WAFv2 and SSM types a stack created, read by physical id.

    GetResource returns each with the template's values, but refuses an inline IAM policy (no read
    handler) and a metric filter's bare name (its identifier is LogGroupName|FilterName).
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    stack = ctx.unique_name("sim2real-xsvc-ccacct-")
    n = {k: ctx.unique_name(f"sim2real-xsvc-ccacct-{k.lower()}-") for k in _NAMED}
    budget = max(120.0, min(900.0, (ctx.time_left() or 900.0) - 300.0))

    stack_id = create_stack(ctx, cf, stack, _template(n), Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=budget)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}"

    def physical(logical, shape):
        value = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"]["PhysicalResourceId"]
        assert re.fullmatch(shape, value), f"{logical} physical id {value!r} is not {shape!r}"
        return value

    assert re.fullmatch(_UUID, out["IpSetId"]), f"IPSet Id {out['IpSetId']!r}"
    pid = {
        "Role": physical("Role", re.escape(n["Role"])),
        "RolePolicy": physical("RolePolicy", r"[A-Za-z0-9-]{1,128}"),
        "Key": physical("Key", _UUID),
        "Rule": physical("Rule", re.escape(n["Rule"])),
        "Filter": physical("Filter", re.escape(n["Filter"])),
        "Dashboard": physical("Dashboard", re.escape(n["Dashboard"])),
        "Composite": physical("Composite", re.escape(n["Composite"])),
        "IpSet": physical("IpSet", re.escape(f"{n['IpSet']}|{out['IpSetId']}|REGIONAL")),
        "Association": physical("Association", re.escape(out["AssociationId"])),
    }
    assert re.fullmatch(_UUID, out["AssociationId"]), f"association id {out['AssociationId']!r}"

    ident, p = _returned(cc, "AWS::IAM::Role", pid["Role"])
    group_arn = f"{prefix}:logs:{ctx.region}:{ctx.account}:log-group:{n['Group']}:*"
    want = {"PolicyName": n["Policy"], "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
        "Action": "logs:PutLogEvents", "Resource": group_arn, "Effect": "Allow"}]}}
    assert (ident, p["RoleName"], p["Arn"]) == (pid["Role"], n["Role"], out["RoleArn"]), (
        f"role reads {ident!r} {p!r}")
    # The stack's separate AWS::IAM::Policy shows up as the role's inline policy.
    assert p["Policies"] == [want], f"role policies {p['Policies']!r}, expected {[want]!r}"
    assert p["AssumeRolePolicyDocument"]["Statement"] == [{
        "Action": "sts:AssumeRole", "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"}}], f"trust {p!r}"
    assert _tags(p) == {"sim2real": stack}, f"role tags {_tags(p)!r}"

    _refused(_get(cc, "AWS::IAM::Policy", pid["RolePolicy"]), "UnsupportedActionException",
             "does not support READ action", "the inline policy")

    ident, p = _returned(cc, "AWS::KMS::Key", pid["Key"])
    key_policy = {"Version": "2012-10-17", "Statement": [{
        "Action": "kms:*", "Resource": "*", "Effect": "Allow",
        "Principal": {"AWS": f"{prefix}:iam::{ctx.account}:root"}}]}
    assert (ident, p["KeyId"], p["Arn"], p["Description"], p["Enabled"], p["KeyPolicy"]) == (
        pid["Key"], pid["Key"], out["KeyArn"], "stack key", True, key_policy), f"key reads {p!r}"

    # The rule's physical id is its name; GetResource accepts it and answers with the Arn.
    ident, p = _returned(cc, "AWS::Events::Rule", pid["Rule"])
    assert (ident, p["Arn"], p["Name"], p["State"], p["EventPattern"]) == (
        out["RuleArn"], out["RuleArn"], n["Rule"], "DISABLED", _PATTERN), f"rule reads {ident!r} {p!r}"
    assert out["RuleArn"] == f"{prefix}:events:{ctx.region}:{ctx.account}:rule/{n['Rule']}", (
        f"rule Arn {out['RuleArn']!r}")

    _refused(_get(cc, "AWS::Logs::MetricFilter", pid["Filter"]), "ValidationException",
             "is not valid for identifier [/properties/LogGroupName, /properties/FilterName]",
             "the bare filter name")
    compound = f"{n['Group']}|{n['Filter']}"
    ident, p = _returned(cc, "AWS::Logs::MetricFilter", compound)
    want = {"FilterName": n["Filter"], "LogGroupName": n["Group"], "FilterPattern": "ERROR"}
    assert ident == compound and {k: p.get(k) for k in want} == want, f"filter reads {p!r}"
    assert [{k: m.get(k) for k in ("MetricName", "MetricNamespace", "MetricValue")}
            for m in p["MetricTransformations"]] == [
        {"MetricName": "Errors", "MetricNamespace": n["Filter"], "MetricValue": "1"}], (
        f"filter transformations {p['MetricTransformations']!r}")

    ident, p = _returned(cc, "AWS::CloudWatch::Dashboard", pid["Dashboard"])
    assert (ident, p["DashboardName"], json.loads(p["DashboardBody"])) == (
        n["Dashboard"], n["Dashboard"], _BODY), f"dashboard reads {p!r}"

    ident, p = _returned(cc, "AWS::CloudWatch::CompositeAlarm", pid["Composite"])
    assert (ident, p["AlarmName"], p["AlarmRule"], p["ActionsEnabled"], p["Arn"]) == (
        n["Composite"], n["Composite"], f'ALARM("{n["Alarm"]}")', False, out["CompositeArn"]), (
        f"composite alarm reads {p!r}")

    # The IPSet's physical id is already its Name|Id|Scope compound identifier.
    ident, p = _returned(cc, "AWS::WAFv2::IPSet", pid["IpSet"])
    assert (ident, p["Name"], p["Id"], p["Scope"], p["Addresses"], p["Arn"]) == (
        pid["IpSet"], n["IpSet"], out["IpSetId"], "REGIONAL", _ADDRESSES, out["IpSetArn"]), (
        f"IPSet reads {ident!r} {p!r}")

    ident, p = _returned(cc, "AWS::SSM::Association", pid["Association"])
    assert (ident, p["AssociationId"], p["AssociationName"], p["Name"], p["Targets"]) == (
        out["AssociationId"], out["AssociationId"], n["Association"], n["Document"],
        [{"Key": "tag:sim2real-target", "Values": [n["Association"]]}]), (
        f"association reads {p!r}")

    delete_stack(cf, stack_id)
    wait_s = max(30.0, min(120.0, (ctx.time_left() or 900.0) - 60.0))
    # After the stack delete each read answers its handler's not-found refusal.
    for type_name, ident in (("AWS::CloudWatch::Dashboard", n["Dashboard"]),
                             ("AWS::WAFv2::IPSet", pid["IpSet"])):
        _refused(_gone(cc, type_name, ident, wait_s), "ResourceNotFoundException",
                 "HandlerErrorCode: NotFound", f"the deleted {type_name}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
