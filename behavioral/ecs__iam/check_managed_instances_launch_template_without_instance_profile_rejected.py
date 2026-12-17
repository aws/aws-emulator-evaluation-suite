"""managed-instances-launch-template-without-instance-profile-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-launch-template-without-instance-profile-rejected"
GROUP = "iam-roles"
SERVICES = ["ecs", "iam"]

_IAM_TAGS = [{"Key": "sim2real", "Value": "ecs-mi-profile-absent"}]
_ECS_TAGS = [{"key": "sim2real", "value": "ecs-mi-profile-absent"}]


def _doc(statements) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _trust(service: str) -> str:
    return _doc([{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}])


def _refusal(fn):
    """(code, message) of the refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _providers_named(ecs, name: str) -> list:
    got = ecs.describe_capacity_providers(capacityProviders=[name])
    return [cp for cp in got["capacityProviders"] if cp["name"] == name]


def _remove_provider(ecs, cluster: str, name: str, budget_s: float = 240.0) -> None:
    """Delete the provider and wait until ECS stops listing it as live, so its roles outlive it."""
    try:
        ecs.delete_capacity_provider(capacityProvider=name, cluster=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ClientException", "ClusterNotFoundException"):
            raise
        if not _providers_named(ecs, name):
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        live = [cp for cp in _providers_named(ecs, name) if cp["status"] != "INACTIVE"]
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still live after {budget_s}s: {live[0]['status']!r}")
        time.sleep(2)


def _roles(ctx, iam):
    """An instance profile for the instances and an infrastructure role that may pass it to EC2."""
    instance_role = ctx.unique_name("sim2real-xsvc-mi-node-")
    iam.create_role(RoleName=instance_role, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                    Tags=_IAM_TAGS)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=instance_role), "NoSuchEntity"))
    instance_role_arn = iam.get_role(RoleName=instance_role)["Role"]["Arn"]
    iam.put_role_policy(RoleName=instance_role, PolicyName="agent", PolicyDocument=_doc([
        {"Effect": "Allow", "Action": ["ecs:DiscoverPollEndpoint"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecs:RegisterContainerInstance", "ecs:SubmitAttachmentStateChanges",
                                       "ecs:SubmitTaskStateChange"], "Resource": "arn:aws:ecs:*:*:cluster/*"},
        {"Effect": "Allow", "Action": ["ecs:Poll", "ecs:StartTelemetrySession", "ecs:PutSystemLogEvents"],
         "Resource": ["arn:aws:ecs:*:*:container-instance/*", "arn:aws:ecs:*:*:task-set/*"]},
    ]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=instance_role, PolicyName="agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=instance_role, Tags=_IAM_TAGS)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=instance_role),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=instance_role, RoleName=instance_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=instance_role, RoleName=instance_role), "NoSuchEntity"))
    profile_arn = iam.get_instance_profile(InstanceProfileName=instance_role)["InstanceProfile"]["Arn"]

    infra_role = ctx.unique_name("sim2real-xsvc-mi-infra-")
    infra_arn = iam.create_role(RoleName=infra_role, AssumeRolePolicyDocument=_trust("ecs.amazonaws.com"),
                                Tags=_IAM_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=infra_role), "NoSuchEntity"))
    managed = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
    iam.put_role_policy(RoleName=infra_role, PolicyName="fleet", PolicyDocument=_doc([
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplate"],
         "Resource": "arn:aws:ec2:*:*:launch-template/*", "Condition": managed},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
         "Resource": "arn:aws:ec2:*:*:launch-template/*",
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "ecs.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateVolume"],
         "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*",
                      "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:volume/*"],
         "Condition": managed},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*",
                      "arn:aws:ec2:*::image/*", "arn:aws:ec2:*:*:launch-template/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateTags"],
         "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:launch-template/*",
                      "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:instance/*",
                      "arn:aws:ec2:*:*:volume/*"]},
        {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": instance_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        {"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"},
    ]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=infra_role, PolicyName="fleet"),
                             "NoSuchEntity"))
    return infra_arn, profile_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Managed Instances launch template that names no EC2 instance profile is refused and nothing
    is created, while the same request naming the check's own IAM instance profile becomes ACTIVE.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
    """
    ecs = ctx.client("ecs")
    # The request leaves out a member the SDK marks required, so it must reach ECS unvalidated.
    unchecked = ctx.client("ecs", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    net = ctx.network()
    subnets, sg = list(net.subnet_ids), net.security_group_id

    infra_arn, profile_arn = _roles(ctx, iam)

    cluster = ctx.unique_name("sim2real-xsvc-mi-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    template = {"ec2InstanceProfileArn": profile_arn,
                "networkConfiguration": {"subnets": subnets[:1], "securityGroups": [sg]}}
    refused_name = ctx.unique_name("sim2real-xsvc-mi-cp-")
    ctx.on_cleanup(lambda: _remove_provider(ecs, cluster, refused_name))
    bare = {k: v for k, v in template.items() if k != "ec2InstanceProfileArn"}
    got = _refusal(lambda: unchecked.create_capacity_provider(
        name=refused_name, cluster=cluster, tags=_ECS_TAGS,
        managedInstancesProvider={"infrastructureRoleArn": infra_arn, "instanceLaunchTemplate": bare}))
    assert got == ("ClientException", "Managed Instances capacity provider must specify an instance profile."), (
        f"a launch template with no instance profile was answered {got!r}")
    assert _providers_named(ecs, refused_name) == [], (
        "the refused provider is listed: " + repr(_providers_named(ecs, refused_name)))

    # fixed-wait: IAM exposes no signal that new roles are assumable by ECS; let them propagate.
    time.sleep(15)
    name = ctx.unique_name("sim2real-xsvc-mi-cp-")
    ctx.on_cleanup(lambda: _remove_provider(ecs, cluster, name))
    created = ecs.create_capacity_provider(
        name=name, cluster=cluster, tags=_ECS_TAGS,
        managedInstancesProvider={"infrastructureRoleArn": infra_arn, "instanceLaunchTemplate": template})
    assert created["capacityProvider"]["name"] == name, f"created {created['capacityProvider']!r}"

    deadline = time.monotonic() + 240
    while True:
        found = _providers_named(ecs, name)
        cp = found[0] if found else {}
        if cp.get("status") == "ACTIVE" or cp.get("updateStatus") == "CREATE_FAILED":
            break
        assert time.monotonic() < deadline, f"provider never settled: {cp!r}"
        time.sleep(2)
    assert (cp["status"], cp.get("updateStatus")) == ("ACTIVE", "CREATE_COMPLETE"), (
        f"the control provider settled as {cp.get('status')!r}/{cp.get('updateStatus')!r}: "
        f"{cp.get('updateStatusReason')!r}")
    mip = cp["managedInstancesProvider"]
    assert mip["infrastructureRoleArn"] == infra_arn, "provider names another infrastructure role"
    assert mip["instanceLaunchTemplate"]["ec2InstanceProfileArn"] == profile_arn, (
        "provider names another instance profile")

    _remove_provider(ecs, cluster, name)
    left = [cp["status"] for cp in _providers_named(ecs, name) if cp["status"] != "INACTIVE"]
    assert left == [], f"the deleted provider is still listed as {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
