"""deploy-hook-type-config-configures-an-activated-guard-hook-that-then-gates-named-stacks."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-hook-type-config-configures-an-activated-guard-hook-that-then-gates-named-stacks"
GROUP = "deploy"
SERVICES = ["cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

_RULE_NAME = "stack_description_says_approved"
_RULE_KEY = "guard/approval.guard"
# The hook reads each gated template; one whose Description is not 'approved' fails the rule.
_RULE_BODY = f"""rule {_RULE_NAME} {{
    Description == 'approved'
}}
"""
_PASSED = "Hook succeeded with message: Successful validation"
_FAILED = (f"Hook failed with message: Template failed validation, the following rule(s) failed: "
           f"{_RULE_NAME}.")


def _hook_settings(rule_uri, gated, mode):
    """The configuration document: enabled on CREATE of exactly the ``gated`` stack names."""
    return {"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": "ENABLED",
        "FailureMode": mode,
        "TargetOperations": ["STACK"],
        "TargetFilters": {"Actions": ["CREATE"]},
        # A hook acts on every stack in the Region; only this check's stacks are named.
        "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": gated}},
        "Properties": {"ruleLocation": {"uri": rule_uri}},
    }}}


def _hook_template(alias, role_arn, settings=None):
    resources = {"Guard": {"Type": "AWS::CloudFormation::TypeActivation", "Properties": {
        "Type": "HOOK", "PublisherId": "aws-hooks", "TypeName": "AWS::Hooks::GuardHook",
        "TypeNameAlias": alias, "ExecutionRoleArn": role_arn,
    }}}
    outputs = {"GuardArn": {"Value": {"Ref": "Guard"}}}
    if settings is not None:
        resources["Settings"] = {"Type": "AWS::CloudFormation::HookTypeConfig", "Properties": {
            "TypeArn": {"Ref": "Guard"}, "Configuration": json.dumps(settings),
        }}
        outputs["SettingsRef"] = {"Value": {"Ref": "Settings"}}
        outputs["SettingsArn"] = {"Value": {"Fn::GetAtt": ["Settings", "ConfigurationArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _gated_template(description):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Description": description,
                       "Resources": {"Token": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})


def _rule_bucket(ctx, s3, bucket):
    """A private, tagged bucket holding only the Guard rule; emptied and deleted at cleanup."""
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def _drop_bucket():
        try:
            for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop_bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_RULE_KEY, Body=_RULE_BODY.encode())


def _guard_role(ctx, iam, name, partition, bucket):
    """The hook's execution role: trusted by the hooks service, reading only the rule object."""
    iam.create_role(RoleName=name, Tags=[{"Key": "sim2real", "Value": name}],
                    AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": "hooks.cloudformation.amazonaws.com"}}]}))

    def _drop_role():
        for step in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="rule-object"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                step()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=name, PolicyName="rule-object", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{_RULE_KEY}"}]}))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


def _configurations(cf, type_arn):
    """BatchDescribeTypeConfigurations for the hook's default alias, as (rows, error rows)."""
    got = cf.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn, "TypeConfigurationAlias": "default"}])
    return got.get("TypeConfigurations", []), got.get("Errors", [])


def _hook_rows(cf, stack_id):
    """(hook type, status, failure mode, invocation point, reason) of each decided hook event."""
    return [(e.get("HookType"), e["HookStatus"], e.get("HookFailureMode"),
             e.get("HookInvocationPoint"), e.get("HookStatusReason"))
            for e in stack_events(cf, stack_id)
            if e.get("HookStatus") and not e["HookStatus"].endswith("_IN_PROGRESS")]


def _await_hook_ready(ctx, cf, names):
    """Ungraded warm-up: create an approved stack under each name until the hook admits one.

    The fresh execution role may not yet be usable by the hook; every graded stack is created
    once, only after a warm-up stack has been admitted.
    """
    tried = []
    for attempt, name in enumerate(names):
        stack_id = create_stack(ctx, cf, name, _gated_template("approved"))
        status = wait_stack(cf, stack_id)
        tried.append((status, _hook_rows(cf, stack_id)))
        delete_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return
        time.sleep(10 * (attempt + 1))
    raise AssertionError(f"the hook never admitted an approved warm-up stack: {tried!r}")


@tags("axis:happy-path", "cap:c7", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-declared HookTypeConfig is the configuration the activated Guard hook acts on.

    The hook admits an approved named stack, stops an unapproved one but not an unnamed one,
    warns after a WARN update, and dropping the config disables it and removes it.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = ctx.unique_name("")
    alias = f"Sim2real::Approval::Gate{tag}"
    bucket = f"sim2real-cfnhtc-{tag}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    _rule_bucket(ctx, s3, bucket)
    role_arn = _guard_role(ctx, iam, f"sim2real-cfnhtc-{tag}", partition, bucket)
    rule_uri = f"s3://{bucket}/{_RULE_KEY}"
    warmups = [f"sim2real-cfnhtc-warm{i}-{tag}" for i in range(4)]
    approved = f"sim2real-cfnhtc-ok-{tag}"
    stopped = f"sim2real-cfnhtc-stop-{tag}"
    warned = f"sim2real-cfnhtc-warn-{tag}"
    unhooked = f"sim2real-cfnhtc-off-{tag}"
    outside = f"sim2real-cfnhtc-out-{tag}"  # never named in StackFilters
    gated = warmups + [approved, stopped, warned, unhooked]

    strict = _hook_settings(rule_uri, gated, "FAIL")
    hook_id = create_stack(ctx, cf, f"sim2real-cfnhtc-hook-{tag}",
                           _hook_template(alias, role_arn, strict))
    status = wait_stack(cf, hook_id)
    assert status == "CREATE_COMPLETE", (
        f"hook stack ended {status!r}: {decisive_rows(stack_events(cf, hook_id))!r}")
    out = stack_outputs(cf, hook_id)
    prefix = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}"
    type_arn = f"{prefix}:type/hook/{alias.replace('::', '-')}"
    config_arn = f"{prefix}:type-configuration/hook/{alias.replace('::', '-')}/default"
    assert out["GuardArn"] == type_arn, f"TypeActivation Ref {out['GuardArn']!r} != {type_arn!r}"
    assert (out["SettingsRef"], out["SettingsArn"]) == (config_arn, config_arn), (
        f"Ref {out['SettingsRef']!r}, GetAtt ConfigurationArn {out['SettingsArn']!r}, "
        f"expected {config_arn!r}")
    physical = cf.describe_stack_resource(StackName=hook_id, LogicalResourceId="Settings")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == config_arn, (
        f"physical id {physical['StackResourceDetail']['PhysicalResourceId']!r}")

    rows, errors = _configurations(cf, type_arn)
    assert errors == [], f"BatchDescribeTypeConfigurations errors {errors!r}"
    seen = [(r.get("Arn"), r.get("Alias"), r.get("TypeArn"), json.loads(r["Configuration"]))
            for r in rows]
    assert seen == [(config_arn, "default", type_arn, strict)], (
        f"configuration rows {seen!r}")

    # In use under FAIL: an approved named stack is admitted, an unapproved one never provisions.
    _await_hook_ready(ctx, cf, warmups)
    ok_id = create_stack(ctx, cf, approved, _gated_template("approved"))
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"approved stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}")
    ok_rows = _hook_rows(cf, ok_id)
    assert ok_rows == [(alias, "HOOK_COMPLETE_SUCCEEDED", "FAIL", "PRE_PROVISION", _PASSED)], (
        f"hook rows on the approved stack {ok_rows!r}")
    stop_id = create_stack(ctx, cf, stopped, _gated_template("unapproved"))
    status = wait_stack(cf, stop_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"unapproved stack ended {status!r}: {decisive_rows(stack_events(cf, stop_id))!r}")
    stop_rows = _hook_rows(cf, stop_id)
    assert stop_rows == [(alias, "HOOK_COMPLETE_FAILED", "FAIL", "PRE_PROVISION", _FAILED)], (
        f"hook rows on the unapproved stack {stop_rows!r}")
    token_rows = decisive_rows(stack_events(cf, stop_id), "Token")
    assert token_rows == [], f"the stopped stack provisioned its handle: {token_rows!r}"

    # Same FAIL configuration, same unapproved template, a stack name outside StackFilters:
    # the hook does not act on it at all.
    out_id = create_stack(ctx, cf, outside, _gated_template("unapproved"))
    status = wait_stack(cf, out_id)
    assert status == "CREATE_COMPLETE", (
        f"unapproved stack outside the stack filter ended {status!r}: "
        f"{decisive_rows(stack_events(cf, out_id))!r}")
    out_rows = _hook_rows(cf, out_id)
    assert out_rows == [], f"the hook evaluated a stack it does not name: {out_rows!r}"
    delete_stack(cf, out_id)

    # Updating the HookTypeConfig to WARN changes the decision on the same unapproved template.
    lenient = _hook_settings(rule_uri, gated, "WARN")
    cf.update_stack(StackName=hook_id, TemplateBody=_hook_template(alias, role_arn, lenient))
    status = wait_stack(cf, hook_id)
    assert status == "UPDATE_COMPLETE", f"WARN update ended {status!r}"
    rows = until(lambda: _configurations(cf, type_arn)[0],
                 lambda rs: [json.loads(r["Configuration"]) for r in rs] == [lenient])
    assert [r["Arn"] for r in rows] == [config_arn], f"updated configuration rows {rows!r}"
    warn_id = create_stack(ctx, cf, warned, _gated_template("unapproved"))
    status = wait_stack(cf, warn_id)
    assert status == "CREATE_COMPLETE", (
        f"unapproved stack under WARN ended {status!r}: {decisive_rows(stack_events(cf, warn_id))!r}")
    warn_rows = _hook_rows(cf, warn_id)
    ignored = f"{_FAILED}. Failure was ignored under WARN mode."
    assert warn_rows == [(alias, "HOOK_COMPLETE_FAILED", "WARN", "PRE_PROVISION", ignored)], (
        f"hook rows on the warned stack {warn_rows!r}")

    # Dropping only the HookTypeConfig disables the still-activated hook: its document reads
    # DISABLED and an unapproved named stack is no longer evaluated.
    for stack_id in (warn_id, stop_id, ok_id):
        delete_stack(cf, stack_id)
    cf.update_stack(StackName=hook_id, TemplateBody=_hook_template(alias, role_arn))
    status = wait_stack(cf, hook_id)
    assert status == "UPDATE_COMPLETE", f"configuration-dropping update ended {status!r}"
    assert cf.describe_type(Arn=type_arn)["DeprecatedStatus"] == "LIVE", "the hook left with it"
    disabled = json.loads(json.dumps(lenient))
    disabled["CloudFormationConfiguration"]["HookConfiguration"]["HookInvocationStatus"] = "DISABLED"
    rows = until(lambda: _configurations(cf, type_arn)[0],
                 lambda rs: [json.loads(r["Configuration"]) for r in rs] == [disabled])
    assert [r["Arn"] for r in rows] == [config_arn], f"configuration rows after the drop {rows!r}"
    off_id = create_stack(ctx, cf, unhooked, _gated_template("unapproved"))
    status = wait_stack(cf, off_id)
    assert status == "CREATE_COMPLETE", (
        f"unapproved stack with the hook disabled ended {status!r}: "
        f"{decisive_rows(stack_events(cf, off_id))!r}")
    off_rows = _hook_rows(cf, off_id)
    assert off_rows == [], f"the disabled hook still evaluated a stack: {off_rows!r}"
    delete_stack(cf, off_id)

    delete_stack(cf, hook_id)
    after = until(lambda: cf.describe_type(Arn=type_arn),
                  lambda d: d.get("DeprecatedStatus") == "DEPRECATED")
    assert (after["TypeName"], after["Type"]) == (alias, "HOOK"), f"deactivated hook {after!r}"
    rows, errors = until(lambda: _configurations(cf, type_arn), lambda got: got[0] == [])
    want_err = [{"ErrorCode": "404", "ErrorMessage": "TypeConfiguration not found",
                 "TypeConfigurationIdentifier": {"TypeArn": type_arn,
                                                 "TypeConfigurationAlias": "default"}}]
    assert errors == want_err, f"after the stack delete the configuration read answers {errors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
