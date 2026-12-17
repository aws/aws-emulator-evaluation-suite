"""managed-instances-provider-rejects-a-role-arn-as-instance-profile."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-provider-rejects-a-role-arn-as-instance-profile"
GROUP = "capacity-providers"
SERVICES = ["ecs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _infra_policy(instance_role_arn: str) -> str:
    """What the infrastructure role needs to launch and tag instances for the provider."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion",
                        "ec2:ModifyLaunchTemplate", "ec2:CreateFleet", "ec2:RunInstances",
                        "ec2:CreateTags", "ec2:CreateVolume", "ec2:Describe*"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn,
             "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        ],
    })


_INSTANCE_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "ecs:DiscoverPollEndpoint", "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["ecs:RegisterContainerInstance", "ecs:Poll", "ecs:StartTelemetrySession",
                    "ecs:PutSystemLogEvents", "ecs:SubmitAttachmentStateChanges",
                    "ecs:SubmitTaskStateChange"],
         "Resource": "*"},
    ],
})


def _make_role(ctx, iam, name: str, service: str, policy: str) -> str:
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="provider", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="provider"), "NoSuchEntity"
    ))
    return arn


def _provider(ecs, name: str) -> dict | None:
    got = ecs.describe_capacity_providers(capacityProviders=[name])["capacityProviders"]
    return got[0] if got else None


def _drop_provider(ecs, name: str, cluster: str) -> None:
    """Delete the provider, then wait until it no longer lists or reads INACTIVE."""
    try:
        ecs.delete_capacity_provider(capacityProvider=name, cluster=cluster)
    except ClientError as exc:
        msg = exc.response["Error"].get("Message", "")
        if not (exc.response["Error"]["Code"] == "ClientException" and "does not exist" in msg):
            raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        cp = _provider(ecs, name)
        if cp is None or cp["status"] == "INACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"capacity provider {name!r} was not gone within 300 s")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Managed Instances capacity provider's ec2InstanceProfileArn must identify an instance
    profile: the instance role's own ARN there is refused and creates nothing, while the profile
    holding that role is accepted under the same provider name.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_InstanceLaunchTemplate.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/managed-instances-instance-profile.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    cluster = ctx.unique_name("sim2real-miprof-")
    provider = ctx.unique_name("sim2real-miprof-cp-")
    instance_role = ctx.unique_name("sim2real-miprof-inst-")
    infra_role = ctx.unique_name("sim2real-miprof-infra-")

    instance_role_arn = _make_role(ctx, iam, instance_role, "ec2.amazonaws.com", _INSTANCE_POLICY)
    iam.create_instance_profile(
        InstanceProfileName=instance_role, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=instance_role), "NoSuchEntity"
    ))
    iam.add_role_to_instance_profile(InstanceProfileName=instance_role, RoleName=instance_role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=instance_role, RoleName=instance_role),
        "NoSuchEntity",
    ))
    profile_arn = iam.get_instance_profile(InstanceProfileName=instance_role)["InstanceProfile"]["Arn"]
    infra_arn = _make_role(ctx, iam, infra_role, "ecs.amazonaws.com", _infra_policy(instance_role_arn))

    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    def create(profile: str):
        return ecs.create_capacity_provider(
            name=provider,
            cluster=cluster,
            managedInstancesProvider={
                "infrastructureRoleArn": infra_arn,
                "instanceLaunchTemplate": {
                    "ec2InstanceProfileArn": profile,
                    "networkConfiguration": {
                        "subnets": list(net.subnet_ids)[:1],
                        "securityGroups": [net.security_group_id],
                    },
                },
            },
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    got = _refusal(lambda: create(instance_role_arn))
    assert got == ("ClientException", (
        "The specified instance profile role arn is invalid. Expected: "
        "arn:partition:iam::account-id:instance-profile/profile-name. "
        "Specify a valid role arn and try again."
    )), (
        f"a role ARN as ec2InstanceProfileArn gave {got!r}"
    )
    assert _provider(ecs, provider) is None, "the refused create left a capacity provider behind"

    # IAM exposes no readiness signal for a new role; ECS assumes the infrastructure role
    # right after the create, so let the roles propagate before the accepted create.
    time.sleep(10)  # fixed-wait: IAM propagation of the just-created roles
    ctx.on_cleanup(lambda: _drop_provider(ecs, provider, cluster))
    made = create(profile_arn)["capacityProvider"]
    assert made["managedInstancesProvider"]["instanceLaunchTemplate"]["ec2InstanceProfileArn"] == (
        profile_arn
    ), f"accepted provider echoes profile {made['managedInstancesProvider']!r}"

    deadline = time.monotonic() + 180
    while True:
        cp = _provider(ecs, provider)
        if cp is not None and cp["status"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider never reached ACTIVE: {cp!r}")
        time.sleep(2)
    stored = cp["managedInstancesProvider"]["instanceLaunchTemplate"]["ec2InstanceProfileArn"]
    assert stored == profile_arn, f"DescribeCapacityProviders reads profile {stored!r}"
    assert cp["cluster"] == cluster, f"provider is bound to cluster {cp.get('cluster')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
