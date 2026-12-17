"""deploy-stack-duplicate-deployment-group-name-fails-name-validation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-duplicate-deployment-group-name-fails-name-validation-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy"]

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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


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


# ---- Check-specific ----

_ROLE = {"Type": "AWS::IAM::Role", "Properties": {
    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]},
    "Policies": [{"PolicyName": "read-instances", "PolicyDocument": {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["ec2:DescribeInstances", "tag:GetResources"],
            "Resource": "*"}]}}],
}}


def _group(app, group):
    return {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
        "ApplicationName": app,
        "DeploymentGroupName": group,
        "ServiceRoleArn": {"Fn::GetAtt": ["GroupRole", "Arn"]},
        "Ec2TagFilters": [{"Key": "sim2real-target", "Value": group, "Type": "KEY_AND_VALUE"}],
    }}


def _owner_template(app, group=None):
    """An application and, optionally, one deployment group in it."""
    resources = {"GroupRole": _ROLE, "App": {"Type": "AWS::CodeDeploy::Application",
                                             "Properties": {"ApplicationName": app,
                                                            "ComputePlatform": "Server"}}}
    if group is not None:
        resources["Group"] = _group({"Ref": "App"}, group)
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _claimant_template(app, group):
    """A second stack declaring a deployment group by name in the first stack's application."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "GroupRole": _ROLE, "Claim": _group(app, group)}})


def _group_names(cd, app):
    return sorted(paginate(cd, "list_deployment_groups", "deploymentGroups",
                           applicationName=app))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack declaring a deployment group name its application holds fails name validation first.

    Nothing is provisioned and the held group is unchanged; once the name is free it deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-xsvc-cddg-app-")
    group = ctx.unique_name("sim2real-xsvc-cddg-g-")

    owner_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cddg-own-"),
                            _owner_template(app, group), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, owner_id)
    assert status == "CREATE_COMPLETE", (
        f"owner stack ended {status!r}: {decisive_rows(stack_events(cf, owner_id))!r}"
    )
    held = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    before = held["deploymentGroupInfo"]
    assert _group_names(cd, app) == [group], f"application holds {_group_names(cd, app)!r}"

    claim_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cddg-claim-"),
                            _claimant_template(app, group), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, claim_id)
    assert status == "ROLLBACK_COMPLETE", f"claimant stack ended {status!r}"
    rows = [(r[0], r[1], r[2], r[3], masked(r[4] or "", ctx.account, app, group), r[5])
            for r in validation_rows(cf, claim_id)]
    # The conflict is keyed by the application and group names together.
    want_rows = [("Claim", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
                  "Resource of type 'AWS::CodeDeploy::DeploymentGroup' with identifier "
                  "'<name>|<name>' already exists.", "/Resources/Claim")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    touched = sorted({e["LogicalResourceId"] for e in stack_events(cf, claim_id)} - {
        cf.describe_stacks(StackName=claim_id)["Stacks"][0]["StackName"]})
    assert touched == [], f"resources the refused stack began provisioning: {touched!r}"

    # The refused claim changed nothing: one group by that name, with the owner's role and filter.
    after = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    assert after["deploymentGroupInfo"] == before, (
        f"the held group changed: {before!r} -> {after['deploymentGroupInfo']!r}"
    )
    assert _group_names(cd, app) == [group], f"application holds {_group_names(cd, app)!r}"

    # Restore: the owner drops its group, and the identical claimant template now deploys.
    cf.update_stack(StackName=owner_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_owner_template(app))
    status = wait_stack(cf, owner_id)
    assert status == "UPDATE_COMPLETE", f"owner update ended {status!r}"
    got = _refusal(lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=group))
    want = ("DeploymentGroupDoesNotExistException",
            f"No Deployment Group found for name: {group}")
    assert got == want, f"expected {want!r}, got {got!r}"
    again_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cddg-again-"),
                            _claimant_template(app, group), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, again_id)
    assert status == "CREATE_COMPLETE", (
        f"identical claimant after the name was freed ended {status!r}: "
        f"{decisive_rows(stack_events(cf, again_id))!r}"
    )
    claimed = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    filters = claimed["deploymentGroupInfo"]["ec2TagFilters"]
    assert filters == [{"Key": "sim2real-target", "Value": group, "Type": "KEY_AND_VALUE"}], (
        f"claimed group filters {filters!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
