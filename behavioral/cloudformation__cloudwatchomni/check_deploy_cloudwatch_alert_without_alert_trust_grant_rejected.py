"""deploy-cloudwatch-alert-without-alert-trust-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cloudwatch-alert-without-alert-trust-grant-rejected"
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


def _listed_alert_ids(cwo, space_id):
    return {a["alertId"] for a in paginate(cwo, "list_alerts", "items", spaceId=space_id)}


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


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """A stack Alert whose profile has no ALERT trust grant fails its create and leaves no alert.

    Once the stack adds the trust grant, the identical Alert deploys and reads back through GetAlert.
    """
    cf = ctx.client("cloudformation")
    cwo = ctx.client("cloudwatchomni")

    domains = paginate(cwo, "list_domains", "items")
    assert domains == [], (
        f"precondition: a CloudWatch domain is once per account and {len(domains)} already exist"
    )

    stack = ctx.unique_name("sim2real-cfnalertneg-")
    names = {k: ctx.unique_name(f"sim2real-cfnalertneg-{k}-") for k in
             ("role", "domain", "space", "profile", "reads", "trust")}
    alert_name = ctx.unique_name("sim2real-cfnalertneg-a-")
    untrusted = json.loads(_template(names))
    del untrusted["Resources"]["AlertTrust"]
    stack_id = create_stack(ctx, cf, stack, json.dumps(untrusted),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    space_id, profile_id = _shaped("SpaceId", out["SpaceId"]), _shaped("ProfileId", out["ProfileId"])

    # Break exactly one thing: the same Alert, its profile lacking the ALERT trust grant.
    with_alert = json.loads(_template(names, _alert(alert_name, "first rule", 9)))
    del with_alert["Resources"]["AlertTrust"]
    with_alert["Resources"]["Alert"]["DependsOn"] = ["ProfileReads"]
    status, failures = _update(cf, stack_id, json.dumps(with_alert))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"untrusted Alert update ended {status!r}"
    reasons = [r for lid, r in failures if lid == "Alert"]
    assert len(reasons) == 1, f"expected one Alert failure, got {failures!r}"
    shown = profile_id.replace(ctx.account, "<account>")
    want = (
        f"The alert cannot assume access profile {shown}. Grant the profile a trust grant with "
        "principalType=ALERT (customAction cloudwatch:AssumeAccessProfile) before creating the "
        "alert. (Service: CloudWatchOmni; Operation: CreateAlert; Status Code: 400; Error Code: "
        "ValidationException; Request ID: <id>)",
        "InvalidRequest",
    )
    got = handler_reason(reasons[0], ctx.account)
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    assert _listed_alert_ids(cwo, space_id) == set(), "the refused Alert is listed in its space"

    # Restore the one thing; the identical Alert now deploys.
    _update_ok(cf, stack_id, _template(names))
    _add_alert(cf, stack_id, _template(names, _alert(alert_name, "first rule", 9)), profile_id)
    alert_id = _shaped("AlertId", stack_outputs(cf, stack_id)["AlertId"])
    listed = until(lambda: _listed_alert_ids(cwo, space_id), lambda ids: alert_id in ids)
    assert listed == {alert_id}, f"the space lists alerts {listed!r}, expected one"
    got_alert = cwo.get_alert(spaceId=space_id, alertId=alert_id)["alert"]
    seen = (got_alert["name"], got_alert["profileId"], got_alert["rule"])
    assert seen == (alert_name, profile_id, _rule(9)), f"GetAlert reads {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
