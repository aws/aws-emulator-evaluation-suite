"""deploy-sagemaker-cfn-app-for-absent-user-profile-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-app-for-absent-user-profile-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # deadline for one stack delete to reach DELETE_COMPLETE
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

_APP_TYPE = "JupyterServer"


def _workspace(names, net, app_owner=None):
    """Role, Domain and UserProfile; with ``app_owner`` also a JupyterServer App for that user."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    resources = {
        "Runner": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": names["role"], "AssumeRolePolicyDocument": trust}},
        "Dom": {"Type": "AWS::SageMaker::Domain", "Properties": {
            "DomainName": names["domain"], "AuthMode": "IAM",
            "VpcId": net["vpc"], "SubnetIds": [net["subnet"]],
            "DefaultUserSettings": {"ExecutionRole": {"Fn::GetAtt": ["Runner", "Arn"]}}}},
        "Member": {"Type": "AWS::SageMaker::UserProfile", "Properties": {
            "DomainId": {"Fn::GetAtt": ["Dom", "DomainId"]},
            "UserProfileName": names["member"]}},
    }
    if app_owner is not None:
        resources["Lab"] = {"Type": "AWS::SageMaker::App", "DependsOn": "Member", "Properties": {
            "AppName": names["app"], "AppType": _APP_TYPE,
            "DomainId": {"Fn::GetAtt": ["Dom", "DomainId"]},
            "UserProfileName": app_owner, "ResourceSpec": {"InstanceType": "system"}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"DomainId": {"Value": {"Fn::GetAtt": ["Dom", "DomainId"]}}}})


def _backoff_on_dependency(fn, attempts=10, base_s=2.0):
    """Call ``fn`` until EC2 stops answering DependencyViolation, at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(base_s * 2 ** attempt, 30.0))


def _drop_domain_groups(ec2, vpc_id, domain_id):
    """Remove the inbound and outbound NFS groups the domain created in the VPC."""
    wanted = [f"security-group-for-inbound-nfs-{domain_id}",
              f"security-group-for-outbound-nfs-{domain_id}"]
    found = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": wanted}],
    )["SecurityGroups"]
    for sg in found:
        if sg["IpPermissions"]:
            ec2.revoke_security_group_ingress(GroupId=sg["GroupId"],
                                              IpPermissions=sg["IpPermissions"])
        if sg["IpPermissionsEgress"]:
            ec2.revoke_security_group_egress(GroupId=sg["GroupId"],
                                             IpPermissions=sg["IpPermissionsEgress"])
    for sg in found:
        try:
            _backoff_on_dependency(
                lambda gid=sg["GroupId"]: ec2.delete_security_group(GroupId=gid))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise


def _drop_home_volume(efs, fs_id, budget_s=600.0):
    """Delete the domain's EFS home volume and its mount targets if they outlived the stack."""
    deadline = time.monotonic() + budget_s
    requested = False
    pause = 2.0
    while True:
        try:
            state = efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return
            raise
        if state["LifeCycleState"] == "available" and not requested:
            targets = efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"]
            for target in targets:
                if target["LifeCycleState"] == "available":
                    efs.delete_mount_target(MountTargetId=target["MountTargetId"])
            if not targets:
                efs.delete_file_system(FileSystemId=fs_id)
                requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"EFS {fs_id} still {state['LifeCycleState']!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _named_apps(sm, domain_id, app):
    return [(a.get("UserProfileName"), a["Status"])
            for a in paginate(sm, "list_apps", "Apps", DomainIdEquals=domain_id)
            if a["AppName"] == app]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation SageMaker App naming a user profile its domain lacks fails and rolls back.

    SageMaker refuses the create, the domain lists no such app, and the same app naming the
    domain's real profile then deploys and runs.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    ec2 = ctx.client("ec2")
    efs = ctx.client("efs")
    shared = ctx.network()
    net = {"vpc": shared.vpc_id, "subnet": shared.subnet_ids[0]}
    names = {"role": ctx.unique_name("sim2real-cfnsmghost-role-"),
             "domain": ctx.unique_name("sim2real-cfnsmghost-dom-"),
             "member": ctx.unique_name("sim2real-cfnsmghost-user-"),
             "app": ctx.unique_name("sim2real-cfnsmghost-lab-")}
    ghost = ctx.unique_name("sim2real-cfnsmghost-nobody-")

    # Registered before the stack, so they run after its delete: the domain's NFS group pair and,
    # should the stack delete leave it, its EFS home volume.
    leftovers = {}

    def _groups_teardown():
        if leftovers.get("domain"):
            _drop_domain_groups(ec2, net["vpc"], leftovers["domain"])

    def _volume_teardown():
        if leftovers.get("efs"):
            _drop_home_volume(efs, leftovers["efs"])

    ctx.on_cleanup(_groups_teardown)
    ctx.on_cleanup(_volume_teardown)

    stack = ctx.unique_name("sim2real-cfnsmghost-")
    stack_id = create_stack(ctx, cf, stack, _workspace(names, net),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    dom = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Dom")
    leftovers["domain"] = dom["StackResourceDetail"].get("PhysicalResourceId")
    if leftovers["domain"]:
        leftovers["efs"] = sm.describe_domain(DomainId=leftovers["domain"]).get(
            "HomeEfsFileSystemId")
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    domain_id = stack_outputs(cf, stack_id)["DomainId"]

    # The one broken input: the App's UserProfileName names no profile in the domain.
    cf.update_stack(StackName=stack_id, TemplateBody=_workspace(names, net, app_owner=ghost),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    reason = failed_reason(stack_events(cf, stack_id), "Lab")
    got = (status, handler_reason(reason, ctx.account, ghost, domain_id),
           _named_apps(sm, domain_id, names["app"]))
    want = ("UPDATE_ROLLBACK_COMPLETE",
            ("Invalid request provided: UserProfile [<name>] does not exist.", "InvalidRequest"),
            [])
    assert got == want, f"the ghost-owner update reads {got!r}, expected {want!r}"

    # Control: the identical App naming the domain's real profile deploys and runs.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_workspace(names, net, app_owner=names["member"]),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"control update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Lab')!r}"
    )
    running = until(lambda: _named_apps(sm, domain_id, names["app"]), bool)
    assert running == [(names["member"], "InService")], f"the control app lists as {running!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
