"""deploy-codedeploy-deployment-groups-ec2-tag-set-and-tag-filters-read-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-codedeploy-deployment-groups-ec2-tag-set-and-tag-filters-read-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy"]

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


def _refusal(fn):
    """Call ``fn()`` and return its ``(code, message)``; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


_FILTER = {"Key": "Name", "Type": "KEY_AND_VALUE", "Value": "web-a"}


def _template(prefix):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                   "tag:GetResources", "autoscaling:DescribeAutoScalingGroups"]}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": f"{prefix}-role", "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "instance-discovery", "PolicyDocument": reads}]}},
            "App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
                "ApplicationName": f"{prefix}-app", "ComputePlatform": "Server"}},
            "SetGroup": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
                "ApplicationName": {"Ref": "App"}, "DeploymentGroupName": f"{prefix}-set",
                "ServiceRoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
                "Ec2TagSet": {"Ec2TagSetList": [{"Ec2TagGroup": [_FILTER]}]}}},
            "FilterGroup": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
                "ApplicationName": {"Ref": "App"}, "DeploymentGroupName": f"{prefix}-filters",
                "ServiceRoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
                "Ec2TagFilters": [_FILTER]}},
        },
        "Outputs": {"AppRef": {"Value": {"Ref": "App"}},
                    "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
                    "SetRef": {"Value": {"Ref": "SetGroup"}},
                    "FilterRef": {"Value": {"Ref": "FilterGroup"}}},
    })


_APP_NAME_IN_TEXT = re.compile(r"(?<=: )[A-Za-z0-9._+-]{1,100}$")


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloudFormation Ec2TagSet and Ec2TagFilters on two deployment groups read back from CodeDeploy.

    The tag set comes back as ec2TagSet's list of tag-group lists; the filters as ec2TagFilters.
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    stack = ctx.unique_name("sim2real-xsvc-cdtags-")
    app = f"{stack}-app"

    def budget():
        return max(60.0, min(600.0, (ctx.time_left() or 900.0) - 120.0))

    stack_id = create_stack(ctx, cf, stack, _template(stack),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=budget())
    events = stack_events(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {decisive_rows(events)!r}"
    done = {lid for lid, st in decisive_rows(events) if st == "CREATE_COMPLETE"}
    assert {"Role", "App", "SetGroup", "FilterGroup"} <= done, f"created resources {done!r}"
    out = stack_outputs(cf, stack_id)
    want_refs = (app, f"{stack}-set", f"{stack}-filters")
    assert (out["AppRef"], out["SetRef"], out["FilterRef"]) == want_refs, f"Refs {out!r}"

    apps = paginate(cd, "list_applications", "applications")
    assert app in apps, f"ListApplications does not list {app!r}"
    info = cd.get_application(applicationName=app)["application"]
    assert info["computePlatform"] == "Server", f"computePlatform {info['computePlatform']!r}"
    groups = paginate(cd, "list_deployment_groups", "deploymentGroups", applicationName=app)
    assert sorted(groups) == sorted(want_refs[1:]), f"ListDeploymentGroups {groups!r}"

    tag_row = {"Key": "Name", "Value": "web-a", "Type": "KEY_AND_VALUE"}
    set_group = cd.get_deployment_group(
        applicationName=app, deploymentGroupName=f"{stack}-set")["deploymentGroupInfo"]
    got = (set_group.get("ec2TagSet"), set_group.get("ec2TagFilters"),
           set_group["serviceRoleArn"])
    assert got == ({"ec2TagSetList": [[tag_row]]}, None, out["RoleArn"]), (
        f"tag-set group reads (ec2TagSet, ec2TagFilters, role) {got!r}"
    )
    filter_group = cd.get_deployment_group(
        applicationName=app, deploymentGroupName=f"{stack}-filters")["deploymentGroupInfo"]
    got = (filter_group.get("ec2TagFilters"), filter_group.get("ec2TagSet"))
    assert got == ([tag_row], None), f"tag-filter group reads (ec2TagFilters, ec2TagSet) {got!r}"

    delete_stack(cf, stack_id)
    code, message = _refusal(lambda: cd.get_application(applicationName=app))
    # The message echoes the application name; the name is masked by its shape.
    masked = _APP_NAME_IN_TEXT.sub("<application-name>", message or "")
    got = (code, masked)
    assert got == ("ApplicationDoesNotExistException",
                   "No application found for name: <application-name>"), (
        f"refusal after delete (code, masked message) {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
