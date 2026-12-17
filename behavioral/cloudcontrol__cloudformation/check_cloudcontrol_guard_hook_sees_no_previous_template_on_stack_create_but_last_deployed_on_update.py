"""cloudcontrol-guard-hook-sees-no-previous-template-on-stack-create-but-last-deployed-on-update."""
from __future__ import annotations

import json
import time
import uuid
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-guard-hook-sees-no-previous-template-on-stack-create-but-last-deployed-on-update"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation"]

_HOOK_TYPE = "AWS::CloudFormation::GuardHook"
_ABSENT_RULE = "previous_template_absent"
# The rule passes only when the hook input carries no previous template.
_RULES = f"""rule {_ABSENT_RULE} {{
    Previous == null
}}
"""
_RULE_KEY = "guard/previous.guard"
_ROLE_NOT_READY = ("accessdenied", "access denied", "not authorized", "unable to assume")
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _handles(names) -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        n: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for n in names}})


def _await_request(cc, token: str, budget_s: float = 300.0) -> dict:
    """The Cloud Control ProgressEvent once the request leaves PENDING / IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"Cloud Control request stuck at {event!r} after {budget_s}s")
        time.sleep(2)


def _settle(cf, stack_id: str, budget_s: float = 600.0) -> str:
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the target stack once nothing is in flight and require DELETE_COMPLETE."""
    if _settle(cf, stack_id) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"target stack delete ended {final!r}")


def _registered_arn(cf, alias: str, budget_s: float = 90.0) -> str:
    """The registry's ARN for the hook, polled until the type is visible there."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return cf.describe_type(Type="HOOK", TypeName=alias)["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TypeNotFoundException":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"the registry never showed hook {alias!r} in {budget_s}s")
        time.sleep(2)


def _remove_hook(cc, hook_arn: str) -> None:
    """Deactivate the hook through Cloud Control; a NotFound outcome means it is already gone."""
    try:
        token = cc.delete_resource(TypeName=_HOOK_TYPE,
                                   Identifier=hook_arn)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _await_request(cc, token)
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"Cloud Control could not delete the hook: {event!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _rule_bucket(ctx, s3, bucket: str) -> str:
    """A private bucket holding the rule file and the hook's reports; returns the rule's URI."""
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_object(Bucket=bucket, Key=_RULE_KEY, Body=_RULES.encode())
    return f"s3://{bucket}/{_RULE_KEY}"


def _hook_role(ctx, iam, role: str, bucket: str) -> str:
    """A role hooks assume, allowed to read the rule object and write reports."""
    arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": role}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17", "Statement": [{
                                  "Effect": "Allow", "Action": "sts:AssumeRole",
                                  "Principal": {"Service": "hooks.cloudformation.amazonaws.com"}}]}),
                          )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-guard-rules", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/{_RULE_KEY}"}, {
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/cfn-guard-validate-report/*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-guard-rules"),
        "NoSuchEntity"))
    return arn


def _hook_rows(cf, stack_id: str, alias: str) -> list:
    """(status, failure mode, reason) of each finished hook evaluation of the stack, oldest first."""
    events = [e for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in page["StackEvents"]][::-1]
    return [(e.get("HookStatus"), e.get("HookFailureMode"), e.get("HookStatusReason"))
            for e in events if e.get("HookType") == alias
            and e.get("HookStatus") not in (None, "HOOK_IN_PROGRESS")]


def _first_deploy(ctx, cf, names, alias):
    """Create the one-handle stack, moving to the next name only while the hook role propagates."""
    seen = []
    for i, name in enumerate(names):
        stack_id = cf.create_stack(StackName=name, TemplateBody=_handles(["FirstHandle"]),
                                   Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
        ctx.on_cleanup(lambda s=stack_id: _remove_stack(cf, s))
        status = _settle(cf, stack_id)
        rows = _hook_rows(cf, stack_id, alias)
        if rows and rows[-1][0] == "HOOK_COMPLETE_SUCCEEDED":
            return stack_id, status, rows
        seen.append((status, rows))
        assert rows and all(any(m in (r[2] or "").lower() for m in _ROLE_NOT_READY)
                            for r in rows), f"the create was judged for another reason: {seen!r}"
        # poll-interval: backoff while the new hook role propagates through IAM.
        time.sleep(5 * 2 ** i)
    raise AssertionError(f"the hook's role never became usable: {seen!r}")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Guard hook created through Cloud Control evaluates a stack create with no Previous template
    and the stack's update with the last deployed template as Previous, so its rules can tell them
    apart; in WARN mode the failed update rule lets the update complete.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/guard-hooks-write-rules.html
    """
    cc = ctx.client("cloudcontrol")
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-gdprev-").lower()
    rule_uri = _rule_bucket(ctx, s3, bucket)
    role_arn = _hook_role(ctx, iam, ctx.unique_name("sim2real-xsvc-gdprev-"), bucket)
    names = [ctx.unique_name("sim2real-xsvc-gdprev-st-") for _ in range(4)]
    alias = f"Simreal::Prevtpl::G{uuid.uuid4().hex[:10]}"

    started = cc.create_resource(TypeName=_HOOK_TYPE, DesiredState=json.dumps({
        "Alias": alias, "RuleLocation": {"Uri": rule_uri}, "LogBucket": bucket,
        "ExecutionRole": role_arn,
        "HookStatus": "ENABLED", "FailureMode": "WARN", "TargetOperations": ["STACK"],
        "TargetFilters": {"Actions": ["CREATE", "UPDATE"]},
        # Hooks apply Region-wide; only this check's stack names are evaluated.
        "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": names}},
    }))["ProgressEvent"]
    made = _await_request(cc, started["RequestToken"])
    hook_arn = made.get("Identifier")
    if hook_arn:
        ctx.on_cleanup(lambda h=hook_arn: _remove_hook(cc, h))
    assert made["OperationStatus"] == "SUCCESS", f"Cloud Control hook create ended {made!r}"
    registered = _registered_arn(cf, alias)
    assert registered == hook_arn, (
        f"the registry reads the hook at {registered!r}, Cloud Control named {hook_arn!r}")

    first_body = _handles(["FirstHandle"])
    stack_id, status, create_rows = _first_deploy(ctx, cf, names, alias)
    assert status == "CREATE_COMPLETE", f"the first deploy ended {status!r}"
    assert create_rows[-1] == ("HOOK_COMPLETE_SUCCEEDED", "WARN",
                               "Hook succeeded with message: Successful validation"), (
        f"hook evaluation of the create: {create_rows!r}")

    second_body = _handles(["FirstHandle", "SecondHandle"])
    cf.update_stack(StackName=stack_id, TemplateBody=second_body)
    status = _settle(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"the update ended {status!r}"
    update_rows = _hook_rows(cf, stack_id, alias)[len(create_rows):]

    # The hook writes its full report for the stack under the stack id it evaluated.
    prefix = f"cfn-guard-validate-report/{quote(stack_id, safe='')}/"
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]
    inputs = {}
    for key in keys:
        for entry in json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read()):
            hook_context = entry.get("hook_context") or {}
            inputs.setdefault(hook_context.get("action_invocation_point"), []).append(
                (key, hook_context.get("target_model")))
    assert sorted(inputs) == ["CREATE_PRE_PROVISION", "UPDATE_PRE_PROVISION"], (
        f"reports kept for the stack cover {sorted(inputs, key=str)!r} in {len(keys)} file(s)")
    assert [m for _, m in inputs["CREATE_PRE_PROVISION"]] == [
        {"template": first_body, "previousTemplate": ""}], (
        f"the create's report shows the hook input as {inputs['CREATE_PRE_PROVISION']!r}")
    assert [m for _, m in inputs["UPDATE_PRE_PROVISION"]] == [
        {"template": second_body, "previousTemplate": first_body}], (
        f"the update's report shows the hook input as {inputs['UPDATE_PRE_PROVISION']!r}")

    update_key = inputs["UPDATE_PRE_PROVISION"][0][0]
    reason = (f"Hook failed with message: Template failed validation, the following rule(s) failed:"
              f" {_ABSENT_RULE}. Full output was written to s3://{bucket}/{update_key}."
              " Failure was ignored under WARN mode.")
    assert update_rows == [("HOOK_COMPLETE_FAILED", "WARN", reason)], (
        f"hook evaluation of the update: {update_rows!r}")

    held = sorted(s["LogicalResourceId"]
                  for page in cf.get_paginator("list_stack_resources").paginate(StackName=stack_id)
                  for s in page["StackResourceSummaries"])
    assert held == ["FirstHandle", "SecondHandle"], f"the updated stack holds {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
