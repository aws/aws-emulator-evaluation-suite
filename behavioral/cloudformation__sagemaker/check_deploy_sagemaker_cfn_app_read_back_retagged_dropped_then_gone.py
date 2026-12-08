"""deploy-sagemaker-cfn-app-read-back-retagged-dropped-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-app-read-back-retagged-dropped-then-gone"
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def refusal(fn, account, region, *names):
    """``(code, message)`` ``fn()`` is refused with, the account, region and run names masked.

    A call that succeeds fails here, so no success ever compares equal to a refusal.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = masked(err.get("Message") or "", account, *names)
        return err.get("Code"), message.replace(f":{region}:", ":<region>:")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_APP_TYPE = "JupyterServer"


def _studio_template(names, net, app_label=None):
    """Role, Domain and UserProfile; with ``app_label`` also a JupyterServer App tagged with it."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    resources = {
        "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": names["role"], "AssumeRolePolicyDocument": trust}},
        "Studio": {"Type": "AWS::SageMaker::Domain", "Properties": {
            "DomainName": names["domain"], "AuthMode": "IAM",
            "VpcId": net["vpc"], "SubnetIds": [net["subnet"]],
            "DefaultUserSettings": {"ExecutionRole": {"Fn::GetAtt": ["ExecRole", "Arn"]}}}},
        "Person": {"Type": "AWS::SageMaker::UserProfile", "Properties": {
            "DomainId": {"Fn::GetAtt": ["Studio", "DomainId"]},
            "UserProfileName": names["profile"]}},
    }
    outputs = {"DomainId": {"Value": {"Fn::GetAtt": ["Studio", "DomainId"]}}}
    if app_label is not None:
        resources["Notebook"] = {"Type": "AWS::SageMaker::App", "DependsOn": "Person",
                                 "Properties": {
            "AppName": names["app"], "AppType": _APP_TYPE,
            "DomainId": {"Fn::GetAtt": ["Studio", "DomainId"]},
            "UserProfileName": names["profile"],
            "ResourceSpec": {"InstanceType": "system"},
            "Tags": [{"Key": "sim2real-app", "Value": app_label}]}}
        outputs["AppRef"] = {"Value": {"Ref": "Notebook"}}
        outputs["AppArn"] = {"Value": {"Fn::GetAtt": ["Notebook", "AppArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _retry_dependency(fn, attempts=10, base_s=2.0):
    """Run ``fn`` again while EC2 answers DependencyViolation (an ENI still detaching)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(base_s * 2 ** attempt, 30.0))


def _retire_nfs_groups(ec2, vpc_id, domain_id):
    """Delete the NFS security-group pair the domain left in the VPC, rules first."""
    names = [f"security-group-for-{d}-nfs-{domain_id}" for d in ("inbound", "outbound")]
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": names}],
    )["SecurityGroups"]
    for group in groups:
        if group["IpPermissions"]:
            ec2.revoke_security_group_ingress(GroupId=group["GroupId"],
                                              IpPermissions=group["IpPermissions"])
        if group["IpPermissionsEgress"]:
            ec2.revoke_security_group_egress(GroupId=group["GroupId"],
                                             IpPermissions=group["IpPermissionsEgress"])
    for group in groups:
        try:
            _retry_dependency(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise


def _retire_home_efs(efs, fs_id, budget_s=600.0):
    """Remove the domain's home file system if the stack delete left it; return once it is gone."""
    deadline = time.monotonic() + budget_s
    deleted = False
    pause = 2.0
    while True:
        try:
            fs = efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return
            raise
        if fs["LifeCycleState"] == "available" and not deleted:
            mounts = efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"]
            for mount in mounts:
                if mount["LifeCycleState"] == "available":
                    efs.delete_mount_target(MountTargetId=mount["MountTargetId"])
            if not mounts:
                efs.delete_file_system(FileSystemId=fs_id)
                deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"home file system {fs_id} still {fs['LifeCycleState']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _app_status(sm, domain_id, profile, app):
    return sm.describe_app(DomainId=domain_id, UserProfileName=profile, AppType=_APP_TYPE,
                           AppName=app)["Status"]


def _app_tags(sm, arn):
    return {t["Key"]: t["Value"] for t in paginate(sm, "list_tags", "Tags", ResourceArn=arn)
            if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation SageMaker App reads back through SageMaker with its type, spec, ARN and tags.

    A tag update keeps the same app, dropping it from the template deletes it while its profile
    remains, and after the stack delete the domain is gone and the app reads Deleted.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    ec2 = ctx.client("ec2")
    efs = ctx.client("efs")
    shared = ctx.network()
    net = {"vpc": shared.vpc_id, "subnet": shared.subnet_ids[0]}
    stack = ctx.unique_name("sim2real-cfnsmapp-")
    names = {"role": ctx.unique_name("sim2real-cfnsmapp-role-"),
             "domain": ctx.unique_name("sim2real-cfnsmapp-dom-"),
             "profile": ctx.unique_name("sim2real-cfnsmapp-user-"),
             "app": ctx.unique_name("sim2real-cfnsmapp-nb-")}

    # The domain leaves an NFS security-group pair in the VPC and may leave its home file system;
    # both are registered before the stack so LIFO removes them only after the stack is gone.
    made = {}

    def _groups_cleanup():
        if made.get("domain"):
            _retire_nfs_groups(ec2, net["vpc"], made["domain"])

    def _efs_cleanup():
        if made.get("efs"):
            _retire_home_efs(efs, made["efs"])

    ctx.on_cleanup(_groups_cleanup)
    ctx.on_cleanup(_efs_cleanup)

    stack_id = create_stack(ctx, cf, stack, _studio_template(names, net, app_label="first"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    studio = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Studio")
    made["domain"] = studio["StackResourceDetail"].get("PhysicalResourceId")
    if made["domain"]:
        made["efs"] = sm.describe_domain(DomainId=made["domain"]).get("HomeEfsFileSystemId")
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    domain_id, profile, app = out["DomainId"], names["profile"], names["app"]
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}"
    app_arn = f"{prefix}:app/{domain_id}/{profile}/{_APP_TYPE}/{app}"

    # The app as SageMaker lists it under the profile, independent of the stack's Ref.
    listed = until(lambda: [a for a in paginate(sm, "list_apps", "Apps", DomainIdEquals=domain_id,
                                                UserProfileNameEquals=profile)
                            if a["AppName"] == app], bool)
    seen = sm.describe_app(DomainId=domain_id, UserProfileName=profile, AppType=_APP_TYPE,
                           AppName=app)
    got = {
        "listed": [(a["AppType"], a.get("Status")) for a in listed],
        "ref": out["AppRef"], "getatt": out["AppArn"], "arn": seen["AppArn"],
        "type": seen["AppType"], "status": seen["Status"], "domain": seen["DomainId"],
        "profile": seen["UserProfileName"], "instance": seen["ResourceSpec"].get("InstanceType"),
        "tags": _app_tags(sm, seen["AppArn"]),
    }
    want = {
        "listed": [(_APP_TYPE, "InService")],
        "ref": f"{app}|{_APP_TYPE}|{domain_id}|{profile}",
        "getatt": app_arn, "arn": app_arn, "type": _APP_TYPE, "status": "InService",
        "domain": domain_id, "profile": profile, "instance": "system",
        "tags": {"sim2real": stack, "sim2real-app": "first"},
    }
    diff = {k: (got[k], want[k]) for k in want if got[k] != want[k]}
    assert not diff, f"the deployed app differs as (read, expected): {diff!r}"
    created_at = seen["CreationTime"]

    # Tags update in place: the same app (ARN and CreationTime) carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_studio_template(names, net, "second"),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    retagged = until(lambda: _app_tags(sm, app_arn),
                     lambda t: t.get("sim2real-app") != "first")
    again = sm.describe_app(DomainId=domain_id, UserProfileName=profile, AppType=_APP_TYPE,
                            AppName=app)
    got = (retagged, again["AppArn"], again["CreationTime"], again["Status"])
    want = ({"sim2real": stack, "sim2real-app": "second"}, app_arn, created_at, "InService")
    assert got == want, f"after the tag update the app reads {got!r}, expected {want!r}"

    # Dropping the App from the template deletes it while its user profile still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_studio_template(names, net),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"app-dropping update ended {status!r}"
    final = until(lambda: _app_status(sm, domain_id, profile, app), lambda s: s != "Deleting")
    person = sm.describe_user_profile(DomainId=domain_id, UserProfileName=profile)["Status"]
    assert (final, person) == ("Deleted", "InService"), (
        f"after dropping the app it reads {final!r} and its profile {person!r}"
    )

    delete_stack(cf, stack_id)
    gone = refusal(lambda: sm.describe_domain(DomainId=domain_id), ctx.account, ctx.region,
                   domain_id)
    want = ("ResourceNotFound",
            f"Domain [arn:{partition}:sagemaker:<region>:<account>:domain/<name>] does not exist.")
    assert gone == want, f"DescribeDomain after the stack delete reads {gone!r}, not {want!r}"
    # SageMaker keeps answering for a deleted app with its Deleted tombstone, domain gone or not.
    after = _app_status(sm, domain_id, profile, app)
    assert after == "Deleted", f"after the stack delete the app reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
