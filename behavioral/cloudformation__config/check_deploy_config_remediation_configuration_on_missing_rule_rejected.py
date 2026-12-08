"""deploy-config-remediation-configuration-on-missing-rule-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-config-remediation-configuration-on-missing-rule-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "config"]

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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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


# ---- Check-specific: the prerequisites, the template, then run(). ----

_STACK_S = 600.0
_RULE_GONE = (
    "NoSuchConfigRuleException",
    "One or more ConfigRules provided in the request are invalid. "
    "Please check the configRule names.",
)
#: The handler's reason, the missing rule's name masked as <name>.
_REJECTED = (
    "No AWS Config rule found with name <name>. Specify an appropriate AWS Config rule for "
    "RemediationConfiguration and try again. (Service: Config, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _own_recorder(ctx, iam, config):
    """A configuration recorder for the rules: the account's own if it has one, else ours.

    Config allows one customer recorder per Region, so an existing one is used unchanged.
    """
    found = config.describe_configuration_recorders()["ConfigurationRecorders"]
    if [r for r in found if not r.get("servicePrincipal")]:
        return
    role = ctx.unique_name("sim2real-cfnnorule-rec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    recorder = ctx.unique_name("sim2real-cfnnorule-rec-")
    config.put_configuration_recorder(ConfigurationRecorder={
        "name": recorder, "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::S3::Bucket"]},
    })
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: config.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))


def _template(rule, document, remediated_rule):
    """A runbook, a managed rule and a remediation on ``remediated_rule`` (the rule's Ref or not)."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Runbook": {"Type": "AWS::SSM::Document", "Properties": {
            "Name": document, "DocumentType": "Automation", "DocumentFormat": "JSON",
            "Content": {
                "schemaVersion": "0.3",
                "parameters": {"BucketName": {"type": "String"}},
                "mainSteps": [{"name": "wait", "action": "aws:sleep",
                               "inputs": {"Duration": "PT1S"}}],
            },
            "Tags": [{"Key": "sim2real", "Value": document}],
        }},
        "Rule": {"Type": "AWS::Config::ConfigRule", "Properties": {
            "ConfigRuleName": rule,
            "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket"]},
            "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_VERSIONING_ENABLED"},
        }},
        "Remediation": {"Type": "AWS::Config::RemediationConfiguration",
                        "DependsOn": "Rule", "Properties": {
            "ConfigRuleName": remediated_rule,
            "TargetType": "SSM_DOCUMENT",
            "TargetId": {"Ref": "Runbook"},
            "Automatic": False,
            "Parameters": {"BucketName": {"ResourceValue": {"Value": "RESOURCE_ID"}}},
        }},
    }})


def _remediations(config, *rules):
    return config.describe_remediation_configurations(
        ConfigRuleNames=list(rules))["RemediationConfigurations"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A stack's RemediationConfiguration naming no existing Config rule fails and rolls back.

    Config refuses the missing rule and no remediation exists, while the same template naming
    the declared rule deploys and its remediation reads back.
    """
    cf = ctx.client("cloudformation")
    config = ctx.client("config")
    iam = ctx.client("iam")
    _own_recorder(ctx, iam, config)

    good_rule = ctx.unique_name("sim2real-cfnnorule-good-")
    good_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-cfnnorule-goodstack-"),
        _template(good_rule, ctx.unique_name("sim2real-cfnnorule-gdoc-"), {"Ref": "Rule"}))
    bad_rule = ctx.unique_name("sim2real-cfnnorule-bad-")
    missing = ctx.unique_name("sim2real-cfnnorule-missing-")
    bad_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-cfnnorule-badstack-"),
        _template(bad_rule, ctx.unique_name("sim2real-cfnnorule-bdoc-"), missing))

    # Positive control: the remediation on the declared rule deploys and Config reads it.
    status = wait_stack(cf, good_id, timeout_s=_STACK_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    rows = until(ctx, lambda: _remediations(config, good_rule), lambda r: len(r) == 1)
    assert [(r["ConfigRuleName"], r["TargetType"]) for r in rows] == [
        (good_rule, "SSM_DOCUMENT")], f"control remediation reads {rows!r}"

    status = wait_stack(cf, bad_id, timeout_s=_STACK_S)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    early = validation_rows(cf, bad_id)
    assert early == [], f"refused by early validation, not by Config: {early!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Remediation")
    got = handler_reason(reason, ctx.account, missing)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The rollback removed the stack's own rule ...
    until_raises(ctx, lambda: config.describe_config_rules(ConfigRuleNames=[bad_rule]))
    expect_error(lambda: config.describe_config_rules(ConfigRuleNames=[bad_rule]), *_RULE_GONE)
    # ... and no remediation exists on the missing name, nor on that rolled-back rule.
    left = _remediations(config, missing, bad_rule)
    assert left == [], f"a refused remediation is configured: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
