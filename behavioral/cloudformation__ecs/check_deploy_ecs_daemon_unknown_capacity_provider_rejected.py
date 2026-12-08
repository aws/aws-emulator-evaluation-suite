"""deploy-ecs-daemon-unknown-capacity-provider-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ecs-daemon-unknown-capacity-provider-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecs"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline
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


# ---- Check-specific: the Managed Instances prerequisites, the template, then run(). ----

_AGENT_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _infra_policy(partition, instance_role_arn):
    """What ECS needs to launch and tag Managed Instances, scoped to resources it marks managed."""
    managed = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
    ec2 = f"arn:{partition}:ec2:*:*"
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplate"],
         "Resource": f"{ec2}:launch-template/*", "Condition": managed},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
         "Resource": f"{ec2}:launch-template/*",
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "ecs.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateVolume"],
         "Resource": [f"{ec2}:fleet/*", f"{ec2}:instance/*", f"{ec2}:network-interface/*",
                      f"{ec2}:volume/*"], "Condition": managed},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": [f"{ec2}:subnet/*", f"{ec2}:security-group/*", f"arn:{partition}:ec2:*::image/*",
                      f"{ec2}:launch-template/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateTags"],
         "Resource": [f"{ec2}:fleet/*", f"{ec2}:launch-template/*", f"{ec2}:network-interface/*",
                      f"{ec2}:instance/*", f"{ec2}:volume/*"],
         "Condition": {"StringEquals": {"ec2:CreateAction": [
             "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume"]}}},
        {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": instance_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        {"Effect": "Allow", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates",
            "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstanceTypeOfferings",
            "ec2:DescribeAvailabilityZones", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
            "ec2:DescribeVpcs", "ec2:DescribeCapacityReservations"], "Resource": "*"},
    ]})


def _agent_policy(cluster_arn):
    """The ECS agent's calls on a managed instance, limited to this cluster."""
    instances = cluster_arn.replace(":cluster/", ":container-instance/") + "/*"
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ecs:DiscoverPollEndpoint"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecs:RegisterContainerInstance", "ecs:SubmitTaskStateChange",
                                       "ecs:SubmitAttachmentStateChanges"], "Resource": cluster_arn},
        {"Effect": "Allow", "Action": ["ecs:Poll", "ecs:StartTelemetrySession",
                                       "ecs:PutSystemLogEvents"], "Resource": instances},
    ]})


def _drop_role(iam, role, policy, profile=None):
    """Remove the role's inline policy and instance profile, then the role; absent parts are done."""
    steps = [lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy)]
    if profile:
        steps += [lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile,
                                                                RoleName=role),
                  lambda: iam.delete_instance_profile(InstanceProfileName=profile)]
    steps.append(lambda: iam.delete_role(RoleName=role))
    for step in steps:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _drop_capacity_provider(ecs, arn):
    """Delete the provider and poll until it reads INACTIVE or is no longer listed."""
    current = ecs.describe_capacity_providers(capacityProviders=[arn])["capacityProviders"]
    if current and current[0]["status"] != "INACTIVE":
        ecs.delete_capacity_provider(capacityProvider=arn)
    until(lambda: ecs.describe_capacity_providers(capacityProviders=[arn])["capacityProviders"],
          lambda cps: not cps or cps[0]["status"] == "INACTIVE", timeout_s=300.0)


def _drop_cluster(ecs, arn):
    """Delete the cluster, waiting (bounded, with backoff) while its provider is still released."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code not in ("ClusterContainsCapacityProviderException",
                            "UpdateInProgressException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))


def _managed_instances(ctx, ecs, iam):
    """A cluster with an ACTIVE Managed Instances capacity provider in the run's shared network.

    Returns (cluster_arn, capacity_provider_arn); every create registers its delete.
    """
    net = ctx.network()
    infra_role = ctx.unique_name("sim2real-cfnecsd-infra-")
    infra_arn = iam.create_role(RoleName=infra_role, AssumeRolePolicyDocument=_trust(
        "ecs.amazonaws.com"))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, infra_role, "managed-instances"))
    partition = infra_arn.split(":")[1]
    agent_role = ctx.unique_name("sim2real-cfnecsd-agent-")
    agent_arn = iam.create_role(RoleName=agent_role, AssumeRolePolicyDocument=_trust(
        "ec2.amazonaws.com"))["Role"]["Arn"]
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=agent_role)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, agent_role, "ecs-agent", profile=agent_role))
    iam.add_role_to_instance_profile(InstanceProfileName=agent_role, RoleName=agent_role)
    iam.put_role_policy(RoleName=infra_role, PolicyName="managed-instances",
                        PolicyDocument=_infra_policy(partition, agent_arn))

    cluster = ctx.unique_name("sim2real-cfnecsd-cl-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": cluster}])["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster_arn))
    iam.put_role_policy(RoleName=agent_role, PolicyName="ecs-agent",
                        PolicyDocument=_agent_policy(cluster_arn))

    # A just-created role can be refused when ECS first assumes it, so a second and last try
    # follows a wait for IAM; a provider that went INACTIVE is deleted before its successor.
    last = None
    for attempt in range(2):
        name = ctx.unique_name(f"sim2real-cfnecsd-cp{attempt}-")
        try:
            cp_arn = ecs.create_capacity_provider(
                name=name, cluster=cluster, tags=[{"key": "sim2real", "value": name}],
                managedInstancesProvider={
                    "infrastructureRoleArn": infra_arn,
                    "instanceLaunchTemplate": {
                        "ec2InstanceProfileArn": profile_arn,
                        "networkConfiguration": {"subnets": list(net.subnet_ids)[:2],
                                                 "securityGroups": [net.security_group_id]},
                    },
                },
            )["capacityProvider"]["capacityProviderArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 1:
                raise
            last = exc.response["Error"]
            time.sleep(5 * 2 ** attempt)
            continue
        ctx.on_cleanup(lambda arn=cp_arn: _drop_capacity_provider(ecs, arn))
        last = until(
            lambda arn=cp_arn: ecs.describe_capacity_providers(
                capacityProviders=[arn])["capacityProviders"][0],
            lambda cp: cp["status"] != "PROVISIONING", timeout_s=240.0)
        if last["status"] == "ACTIVE":
            return cluster_arn, cp_arn
        if "AccessDenied" not in str(last.get("updateStatusReason")) or attempt == 1:
            break
        _drop_capacity_provider(ecs, cp_arn)
        time.sleep(5 * 2 ** attempt)
    raise AssertionError(f"Managed Instances capacity provider never became ACTIVE: {last!r}")


def _template(family, daemon, cluster_arn, cp_arn, owner):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "AgentDefinition": {"Type": "AWS::ECS::DaemonTaskDefinition", "Properties": {
                "Family": family,
                "ContainerDefinitions": [{
                    "Name": "node-agent", "Image": _AGENT_IMAGE, "Essential": True,
                    "Memory": 64, "Command": ["sleep", "infinity"],
                }],
            }},
            "Agent": {"Type": "AWS::ECS::Daemon", "Properties": {
                "DaemonName": daemon,
                "ClusterArn": cluster_arn,
                "DaemonTaskDefinitionArn": {"Ref": "AgentDefinition"},
                "CapacityProviderArns": [cp_arn],
                "Critical": False,
                "PropagateTags": "DAEMON",
                "EnableECSManagedTags": True,
                "EnableExecuteCommand": False,
                "DeploymentConfiguration": {"DrainPercent": 20, "BakeTimeInMinutes": 0},
                "Tags": [{"Key": "sim2real-owner", "Value": owner}],
            }},
        },
        "Outputs": {
            "DaemonRef": {"Value": {"Ref": "Agent"}},
            "DaemonArn": {"Value": {"Fn::GetAtt": ["Agent", "DaemonArn"]}},
            "DeploymentArn": {"Value": {"Fn::GetAtt": ["Agent", "DeploymentArn"]}},
            "DaemonStatus": {"Value": {"Fn::GetAtt": ["Agent", "DaemonStatus"]}},
            "DefinitionRef": {"Value": {"Ref": "AgentDefinition"}},
        },
    })


def _cluster_daemons(ecs, cluster_arn):
    """Every daemon ARN ListDaemons returns for the cluster, following nextToken to the end."""
    arns, kw = [], {"clusterArn": cluster_arn}
    while True:
        page = ecs.list_daemons(**kw)
        arns += [d["daemonArn"] for d in page["daemonSummariesList"]]
        if not page.get("nextToken"):
            return arns
        kw["nextToken"] = page["nextToken"]


# The masked handler reason AWS returns for a capacity provider ARN that names no provider.
_REJECTED = (
    "Invalid request provided: One or more capacity providers not found or invalid "
    "(Service: Ecs, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation ECS daemon naming a capacity provider that does not exist fails and rolls back.

    ECS refuses the create and no daemon is listed, while the same template on a real provider deploys.
    """
    cf = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    cluster_arn, cp_arn = _managed_instances(ctx, ecs, iam)
    cluster = cluster_arn.rsplit("/", 1)[-1]
    missing = ctx.unique_name("sim2real-cfnecsd-nocp-")
    missing_arn = f"{cp_arn.rsplit('/', 1)[0]}/{missing}"

    # Positive control: the same template with the one property naming the real provider.
    good_daemon = ctx.unique_name("sim2real-cfnecsd-ok-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnecsd-okstack-"), _template(
        ctx.unique_name("sim2real-cfnecsd-oktd-"), good_daemon, cluster_arn, cp_arn, "control"))
    status = wait_stack(cf, good_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_arn = stack_outputs(cf, good_id)["DaemonRef"]
    read = ecs.describe_daemon(daemonArn=good_arn)["daemon"]
    providers = [[c["arn"] for c in r["capacityProviders"]] for r in read["currentRevisions"]]
    assert (read["status"], providers) == ("ACTIVE", [[cp_arn]]), (
        f"control daemon reads {read['status']!r} on {providers!r}"
    )

    bad_daemon = ctx.unique_name("sim2real-cfnecsd-bad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnecsd-badstack-"), _template(
        ctx.unique_name("sim2real-cfnecsd-badtd-"), bad_daemon, cluster_arn, missing_arn, "bad"))
    status = wait_stack(cf, bad_id, timeout_s=900.0)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Agent")
    got = handler_reason(reason, ctx.account, missing, bad_daemon, cluster)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refused daemon never existed: the cluster lists only the control's daemon.
    listed = _cluster_daemons(ecs, cluster_arn)
    assert listed == [good_arn], f"ListDaemons lists {listed!r}, expected only the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
