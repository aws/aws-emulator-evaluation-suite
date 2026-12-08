"""deploy-config-remediation-configuration-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-config-remediation-configuration-round-trip-then-child-and-stack-delete"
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


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _own_recorder(ctx, iam, config):
    """A configuration recorder for the rule: the account's own if it has one, else ours.

    Config allows one customer recorder per Region, so an existing one is used unchanged.
    """
    found = config.describe_configuration_recorders()["ConfigurationRecorders"]
    if [r for r in found if not r.get("servicePrincipal")]:
        return
    role = ctx.unique_name("sim2real-cfnremed-rec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    recorder = ctx.unique_name("sim2real-cfnremed-rec-")
    config.put_configuration_recorder(ConfigurationRecorder={
        "name": recorder, "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::S3::Bucket"]},
    })
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: config.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))


def _document():
    """An Automation runbook of one pause step, taking the two inputs the remediation passes."""
    return {
        "schemaVersion": "0.3",
        "description": "sim2real remediation target",
        "parameters": {
            "BucketName": {"type": "String"},
            "Reason": {"type": "String"},
        },
        "mainSteps": [{"name": "pause", "action": "aws:sleep",
                       "inputs": {"Duration": "PT1S"}}],
    }


def _parameters(reason):
    return {
        "BucketName": {"ResourceValue": {"Value": "RESOURCE_ID"}},
        "Reason": {"StaticValue": {"Values": [reason]}},
    }


def _template(rule, document, reason, with_remediation=True):
    resources = {
        "Runbook": {"Type": "AWS::SSM::Document", "Properties": {
            "Name": document, "DocumentType": "Automation", "DocumentFormat": "JSON",
            "Content": _document(),
            "Tags": [{"Key": "sim2real", "Value": document}],
        }},
        "Rule": {"Type": "AWS::Config::ConfigRule", "Properties": {
            "ConfigRuleName": rule,
            "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket"]},
            "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_VERSIONING_ENABLED"},
        }},
    }
    outputs = {"RuleRef": {"Value": {"Ref": "Rule"}},
               "RuleArn": {"Value": {"Fn::GetAtt": ["Rule", "Arn"]}}}
    if with_remediation:
        resources["Remediation"] = {"Type": "AWS::Config::RemediationConfiguration", "Properties": {
            "ConfigRuleName": {"Ref": "Rule"},
            "TargetType": "SSM_DOCUMENT",
            "TargetId": {"Ref": "Runbook"},
            "ResourceType": "AWS::S3::Bucket",
            "Automatic": False,
            "Parameters": _parameters(reason),
            "ExecutionControls": {"SsmControls": {
                "ConcurrentExecutionRatePercentage": 10, "ErrorPercentage": 20}},
        }}
        outputs["RemediationRef"] = {"Value": {"Ref": "Remediation"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _remediations(config, rule):
    return config.describe_remediation_configurations(
        ConfigRuleNames=[rule])["RemediationConfigurations"]


def _view(rc):
    """The remediation fields the template sets, as Config reports them."""
    return {k: rc.get(k) for k in ("ConfigRuleName", "TargetType", "TargetId", "ResourceType",
                                   "Automatic", "Parameters", "ExecutionControls")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A stack's AWS::Config::RemediationConfiguration reads back through Config on its rule.

    Target, parameters and controls match; an in-place update keeps its Arn, an update dropping
    it removes it while the rule stays, and deleting the stack removes the rule.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-remediationconfiguration.html
    """
    cf = ctx.client("cloudformation")
    config = ctx.client("config")
    iam = ctx.client("iam")
    _own_recorder(ctx, iam, config)

    stack = ctx.unique_name("sim2real-cfnremed-")
    rule = ctx.unique_name("sim2real-cfnremed-r-")
    document = ctx.unique_name("sim2real-cfnremed-d-")
    first, second = "versioning is off", "versioning must be on"

    stack_id = create_stack(ctx, cf, stack, _template(rule, document, first))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Remediation"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (out["RemediationRef"], physical) == (rule, rule), (
        f"Ref {out['RemediationRef']!r} and physical id {physical!r} must be the rule name"
    )
    listed = [r["ConfigRuleName"] for r in paginate(config, "describe_config_rules", "ConfigRules")
              if r["ConfigRuleName"] == rule]
    assert listed == [out["RuleRef"]], f"DescribeConfigRules found {listed!r} for {out!r}"

    got = until(lambda: _remediations(config, rule), lambda rows: len(rows) == 1)
    rc = got[0]
    want = {
        "ConfigRuleName": rule, "TargetType": "SSM_DOCUMENT", "TargetId": document,
        "ResourceType": "AWS::S3::Bucket", "Automatic": False, "Parameters": _parameters(first),
        "ExecutionControls": {"SsmControls": {
            "ConcurrentExecutionRatePercentage": 10, "ErrorPercentage": 20}},
    }
    assert _view(rc) == want, f"Config reads {_view(rc)!r}, expected {want!r}"
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:config:{ctx.region}:{ctx.account}:remediation-configuration/{rule}/"
    assert rc["Arn"].startswith(prefix), f"remediation Arn {rc['Arn']!r}, expected {prefix!r}..."

    # In place: the static value changes on the same configuration (same Arn).
    cf.update_stack(StackName=stack_id, TemplateBody=_template(rule, document, second))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    got = until(lambda: _remediations(config, rule),
                lambda rows: [r.get("Parameters") for r in rows] == [_parameters(second)])
    assert [r["Arn"] for r in got] == [rc["Arn"]], f"the update replaced the remediation: {got!r}"

    # Child before parent: dropping only the remediation removes it while the rule still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(rule, document, second, with_remediation=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "UPDATE_COMPLETE", f"remediation-dropping update ended {status!r}"
    got = until(lambda: _remediations(config, rule), lambda rows: rows == [])
    rules = config.describe_config_rules(ConfigRuleNames=[rule])["ConfigRules"]
    assert [r["ConfigRuleArn"] for r in rules] == [out["RuleArn"]], f"the rule reads {rules!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: config.describe_config_rules(ConfigRuleNames=[rule]))
    expect_error(lambda: config.describe_config_rules(ConfigRuleNames=[rule]), *_RULE_GONE)
    assert _remediations(config, rule) == [], "a remediation outlived its rule and stack"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
