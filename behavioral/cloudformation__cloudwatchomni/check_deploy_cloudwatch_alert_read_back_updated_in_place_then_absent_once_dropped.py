"""deploy-cloudwatch-alert-read-back-updated-in-place-then-absent-once-dropped."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudwatch-alert-read-back-updated-in-place-then-absent-once-dropped"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatchomni"]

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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"],
        "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
    }],
}

# The space role caps what any profile in the space can read: query sessions and the default dataset.
_SPACE_READS = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["cloudwatch:StartTelemetryQuerySession", "cloudwatch:StartTelemetryQuery",
                    "cloudwatch:GetTelemetryQueryResults", "cloudwatch:StopTelemetryQuery",
                    "cloudwatch:StopTelemetryQuerySession", "cloudwatch:ListTelemetryQuerySessions"]},
        {"Effect": "Allow", "Action": ["cloudwatch:GetRecords"],
         "Resource": {"Fn::Sub": "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}"
                                 ":dataset/default"}},
    ],
}

_QUERY = "up"

# Identifier patterns the CloudWatch Omni model declares for SpaceId, ProfileId and AlertId.
_ID_PATTERNS = {
    "SpaceId": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "ProfileId": r"[a-zA-Z0-9_-]{1,64}",
    "AlertId": r"[0-9a-f]{32}",
}


def _shaped(kind, value):
    """Return ``value`` once it matches the model's pattern for ``kind``."""
    assert isinstance(value, str) and re.fullmatch(_ID_PATTERNS[kind], value), (
        f"{kind} output is not shaped like a {kind} (length {len(str(value))})"
    )
    return value


def _alert(name, description, critical):
    """The AWS::CloudWatch::Alert under test: a telemetry rule with both thresholds set."""
    return {
        "Type": "AWS::CloudWatch::Alert",
        "DependsOn": ["AlertTrust", "ProfileReads"],
        "Properties": {
            "SpaceId": {"Fn::GetAtt": ["Space", "SpaceId"]},
            "ProfileId": {"Fn::GetAtt": ["Profile", "ProfileId"]},
            "Name": name,
            "Description": description,
            "NotificationsEnabled": False,
            "Rule": {"TelemetryRule": {
                "Query": {"Language": "PROMQL", "Expression": _QUERY},
                "Condition": {"ThresholdMode": "COUNT_OF_RESULTS", "Comparator": "GTE",
                              "WarningThreshold": 4, "CriticalThreshold": critical},
                "Evaluation": {"IntervalSeconds": 600},
                "NoData": {"TreatAs": "OK"},
            }},
        },
    }


def _template(names, alert=None):
    """Role, Domain, Space, AccessProfile, its two grants and, when given, the Alert."""
    resources = {
        "DataRole": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": names["role"], "AssumeRolePolicyDocument": _TRUST,
            "Policies": [{"PolicyName": "space-telemetry-reads", "PolicyDocument": _SPACE_READS}]}},
        "Domain": {"Type": "AWS::CloudWatch::Domain", "Properties": {
            "Name": names["domain"], "IdentityProviders": ["IAM"]}},
        "Space": {"Type": "AWS::CloudWatch::Space", "Properties": {
            "Name": names["space"],
            "DomainId": {"Fn::GetAtt": ["Domain", "DomainId"]},
            "DataAccessRoleArn": {"Fn::GetAtt": ["DataRole", "Arn"]}}},
        "Profile": {"Type": "AWS::CloudWatch::AccessProfile", "Properties": {
            "SpaceId": {"Fn::GetAtt": ["Space", "SpaceId"]}, "Name": names["profile"]}},
        "ProfileReads": {"Type": "AWS::CloudWatch::AccessGrant", "Properties": {
            "DomainId": {"Fn::GetAtt": ["Domain", "DomainId"]},
            "SpaceId": {"Fn::GetAtt": ["Space", "SpaceId"]},
            "Name": names["reads"],
            "Principal": {"PrincipalType": "ACCESS_PROFILE",
                          "PrincipalId": {"Fn::GetAtt": ["Profile", "ProfileId"]}},
            "Permission": "READ"}},
        "AlertTrust": {"Type": "AWS::CloudWatch::AccessGrant", "Properties": {
            "DomainId": {"Fn::GetAtt": ["Domain", "DomainId"]},
            "SpaceId": {"Fn::GetAtt": ["Space", "SpaceId"]},
            "Name": names["trust"],
            "Principal": {"PrincipalType": "ALERT", "PrincipalId": "ALL"},
            "Permission": "CUSTOM",
            "ScopedActions": [{
                "Actions": ["cloudwatch:AssumeAccessProfile"],
                "Resources": [{"ResourceType": "AccessProfile"}],
            }]}},
    }
    outputs = {
        "SpaceId": {"Value": {"Fn::GetAtt": ["Space", "SpaceId"]}},
        "DomainId": {"Value": {"Fn::GetAtt": ["Domain", "DomainId"]}},
        "ProfileId": {"Value": {"Fn::GetAtt": ["Profile", "ProfileId"]}},
    }
    if alert is not None:
        resources["Alert"] = alert
        outputs.update({
            "AlertRef": {"Value": {"Ref": "Alert"}},
            "AlertId": {"Value": {"Fn::GetAtt": ["Alert", "AlertId"]}},
            "AlertArn": {"Value": {"Fn::GetAtt": ["Alert", "Arn"]}},
            "AlertAccount": {"Value": {"Fn::GetAtt": ["Alert", "AccountId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _rule(critical):
    """The telemetry rule GetAlert is expected to report for the template's rule."""
    return {"telemetryRule": {
        "query": {"language": "PROMQL", "expression": _QUERY},
        "condition": {"thresholdMode": "COUNT_OF_RESULTS", "comparator": "GTE",
                      "warningThreshold": 4.0, "criticalThreshold": float(critical)},
        "evaluation": {"intervalSeconds": 600},
        "noData": {"treatAs": "OK"},
    }}


def _failures(cf, stack_id):
    """(logical id, reason) of every *_FAILED stack event, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _add_alert(cf, stack_id, body, profile_id):
    """Update the stack to ``body``, which adds the Alert; UPDATE_COMPLETE or raise.

    A new ALERT trust grant takes effect after a delay, so only its exact refusal is retried.
    """
    refusal = (f"The alert cannot assume access profile {profile_id}. Grant the profile a trust "
               "grant with principalType=ALERT (customAction cloudwatch:AssumeAccessProfile) "
               "before creating the alert.")
    for attempt in range(6):
        status, failures = _update(cf, stack_id, body)
        if status == "UPDATE_COMPLETE":
            return
        reasons = [r for lid, r in failures if lid == "Alert"]
        if attempt == 5 or not reasons or not reasons[-1].startswith(
                f'Resource handler returned message: "{refusal}'):
            raise AssertionError(f"adding the Alert ended {status!r}: {failures!r}")
        time.sleep(5 * 2 ** min(attempt, 3))  # poll-interval: the grant exposes no readiness state


def _listed_alerts(cwo, space_id):
    """ListAlerts summaries of the space, every page, keyed by alertId."""
    return {a["alertId"]: a for a in paginate(cwo, "list_alerts", "items", spaceId=space_id)}


def _update(cf, stack_id, body):
    """UpdateStack to ``body``; return the terminal status and the *_FAILED rows it added."""
    seen = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=body, Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    return status, [
        (e["LogicalResourceId"], e.get("ResourceStatusReason"))
        for e in stack_events(cf, stack_id)[seen:] if e["ResourceStatus"].endswith("_FAILED")]


def _update_ok(cf, stack_id, body):
    status, failures = _update(cf, stack_id, body)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}: {failures!r}"


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """A stack's AWS::CloudWatch::Alert reads back through GetAlert and ListAlerts with its properties.

    An in-place update keeps its AlertId; dropping it from the stack makes GetAlert report it absent.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alert.html
    """
    cf = ctx.client("cloudformation")
    cwo = ctx.client("cloudwatchomni")

    domains = paginate(cwo, "list_domains", "items")
    assert domains == [], (
        f"precondition: a CloudWatch domain is once per account and {len(domains)} already exist"
    )

    stack = ctx.unique_name("sim2real-cfnalert-")
    names = {k: ctx.unique_name(f"sim2real-cfnalert-{k}-") for k in
             ("role", "domain", "space", "profile", "reads", "trust")}
    alert_name = ctx.unique_name("sim2real-cfnalert-a-")

    stack_id = create_stack(ctx, cf, stack, _template(names), Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    profile_id = _shaped("ProfileId", stack_outputs(cf, stack_id)["ProfileId"])
    _add_alert(cf, stack_id, _template(names, _alert(alert_name, "first rule", 9)), profile_id)
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    space_id, alert_id = _shaped("SpaceId", out["SpaceId"]), _shaped("AlertId", out["AlertId"])
    arn = f"arn:{partition}:cloudwatch:{ctx.region}:{ctx.account}:alert/{alert_id}"

    # The Ref and GetAtt values against an independent, paginated listing of the space's alerts.
    listed = until(lambda: _listed_alerts(cwo, space_id), lambda items: alert_id in items)
    assert set(listed) == {alert_id}, f"the stack's space lists alerts {sorted(listed)!r}, expected one"
    assert out["AlertRef"] == f"{space_id}|{alert_id}", f"Ref of the Alert is {out['AlertRef']!r}"
    assert (out["AlertArn"], out["AlertAccount"]) == (arn, ctx.account), (
        f"GetAtt Arn/AccountId {(out['AlertArn'], out['AlertAccount'])!r}, expected {arn!r}"
    )

    got = cwo.get_alert(spaceId=space_id, alertId=alert_id)["alert"]
    seen = {k: got.get(k) for k in ("name", "description", "spaceId", "profileId", "accountId",
                                    "alertArn", "notificationStatus", "rule")}
    want = {"name": alert_name, "description": "first rule", "spaceId": space_id,
            "profileId": profile_id, "accountId": ctx.account, "alertArn": arn,
            "notificationStatus": "DISABLED", "rule": _rule(9)}
    assert seen == want, f"GetAlert reads {seen!r}, expected {want!r}"

    # The ListAlerts summary carries the same properties as GetAlert.
    fields = ("name", "spaceId", "profileId", "notificationStatus", "alertArn", "createdAt")
    summary = {k: listed[alert_id].get(k) for k in fields}
    expected = {"name": alert_name, "spaceId": space_id, "profileId": profile_id,
                "notificationStatus": "DISABLED", "alertArn": arn, "createdAt": got["createdAt"]}
    assert summary == expected, f"ListAlerts summary reads {summary!r}, expected {expected!r}"

    # Description and the critical threshold update without interruption: same AlertId and createdAt.
    _update_ok(cf, stack_id, _template(names, _alert(alert_name, "second rule", 25)))
    after = cwo.get_alert(spaceId=space_id, alertId=alert_id)["alert"]
    kept = ("alertId", "createdAt", "description", "rule", "name", "profileId", "spaceId",
            "alertArn", "notificationStatus")
    moved = {k: after.get(k) for k in kept}
    stay = {"alertId": alert_id, "createdAt": got["createdAt"], "description": "second rule",
            "rule": _rule(25), "name": alert_name, "profileId": profile_id, "spaceId": space_id,
            "alertArn": arn, "notificationStatus": "DISABLED"}
    assert moved == stay, f"after the in-place update GetAlert reads {moved!r}, expected {stay!r}"

    # Dropping the Alert deletes it while its space still answers.
    _update_ok(cf, stack_id, _template(names))
    gone = ("ResourceNotFoundException", f"No alert '{alert_id}' in space '{space_id}'")
    until_raises(lambda: cwo.get_alert(spaceId=space_id, alertId=alert_id))
    expect_error(lambda: cwo.get_alert(spaceId=space_id, alertId=alert_id), *gone)
    assert cwo.get_space(spaceId=space_id)["space"]["spaceId"] == space_id, "space read failed"
    remaining = until(lambda: _listed_alerts(cwo, space_id), lambda items: alert_id not in items)
    assert remaining == {}, f"the space still lists alerts {sorted(remaining)!r}"

    delete_stack(cf, stack_id)
    expect_error(lambda: cwo.get_alert(spaceId=space_id, alertId=alert_id), *gone)
    left = {d["domainId"] for d in paginate(cwo, "list_domains", "items")}
    assert out["DomainId"] not in left, "the deleted stack's domain is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
