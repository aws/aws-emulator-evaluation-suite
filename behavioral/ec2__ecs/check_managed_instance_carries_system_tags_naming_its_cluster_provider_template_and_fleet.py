"""managed-instance-carries-system-tags-naming-its-cluster-provider-template-and-fleet."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instance-carries-system-tags-naming-its-cluster-provider-template-and-fleet"
GROUP = "managed-instances"
SERVICES = ["ec2", "ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:61651abb4788ccd16a5b9425e6f0827798b9750ec9d038b2e8c23181972edcfa"
)
_OWNER_TAG = "sim2real"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = pause_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _infra_policy(instance_role_arn: str) -> str:
    """What ECS needs to launch, tag and read EC2 capacity for the provider, passing only our role."""
    managed = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
    ours = {"StringEquals": {"ec2:ResourceTag/AmazonECSManaged": "true"}}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:CreateLaunchTemplate",
             "Resource": "arn:aws:ec2:*:*:launch-template/*", "Condition": managed},
            {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
             "Resource": "arn:aws:ec2:*:*:launch-template/*",
             "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "ecs.amazonaws.com"}}},
            {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
             "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*",
                          "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:volume/*"],
             "Condition": managed},
            {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
             "Resource": "arn:aws:ec2:*:*:launch-template/*", "Condition": ours},
            {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
             "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*",
                          "arn:aws:ec2:*::image/*"]},
            {"Effect": "Allow", "Action": "ec2:CreateTags",
             "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:launch-template/*",
                          "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:instance/*",
                          "arn:aws:ec2:*:*:volume/*"],
             "Condition": {"StringEquals": {"ec2:CreateAction": [
                 "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume"]}}},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn,
             "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
            {"Effect": "Allow", "Action": [
                "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates",
                "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstanceTypeOfferings",
                "ec2:DescribeAvailabilityZones", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                "ec2:DescribeVpcs", "ec2:DescribeCapacityReservations"], "Resource": "*"},
        ],
    })


_AGENT_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "ecs:DiscoverPollEndpoint", "Resource": "*"},
        {"Effect": "Allow", "Action": [
            "ecs:RegisterContainerInstance", "ecs:SubmitAttachmentStateChanges",
            "ecs:SubmitTaskStateChange"], "Resource": "arn:aws:ecs:*:*:cluster/*"},
        {"Effect": "Allow", "Action": ["ecs:Poll", "ecs:StartTelemetrySession", "ecs:PutSystemLogEvents"],
         "Resource": ["arn:aws:ecs:*:*:container-instance/*", "arn:aws:ecs:*:*:task-set/*"]},
    ],
})


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _live_provider_instances(ec2, provider: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        IncludeManagedResources=True,
        Filters=[{"Name": "tag:aws:ecs:capacityProviderName", "Values": [provider]},
                 {"Name": "instance-state-name",
                  "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _delete_provider(ecs, ec2, provider: str, cluster: str) -> None:
    """Delete the provider, wait until it is INACTIVE and every instance it launched is terminated."""
    try:
        ecs.delete_capacity_provider(capacityProvider=provider, cluster=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UpdateInProgressException":
            raise
        _wait_for(lambda: ecs.describe_capacity_providers(cluster=cluster)["capacityProviders"],
                  lambda cps: all(c.get("updateStatus", "").endswith("COMPLETE") for c in cps),
                  "provider update settling", 300)
        ecs.delete_capacity_provider(capacityProvider=provider, cluster=cluster)
    _wait_for(lambda: [c for c in ecs.describe_capacity_providers(cluster=cluster)["capacityProviders"]
                       if c["name"] == provider and c["status"] != "INACTIVE"],
              lambda left: not left, f"capacity provider {provider} INACTIVE", 600)
    _wait_for(lambda: _live_provider_instances(ec2, provider), lambda left: not left,
              f"instances of {provider} terminated", 600)


def _delete_cluster(ecs, cluster: str) -> None:
    for attempt in range(10):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code not in ("ClusterContainsTasksException", "ClusterContainsContainerInstancesException",
                            "ClusterContainsCapacityProviderException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


def _stop_task(ecs, cluster: str, task_arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=task_arn)
    _wait_for(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]["lastStatus"],
              lambda s: s == "STOPPED", "task STOPPED", 300)


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance ECS Managed Instances launches carries tags naming its cluster, cluster ARN,
    provider and container instance, the managed and managed-launch markers, and the launch
    template and EC2 fleet it came from, each of which EC2 describes with the instance in it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/instance-details-tags-managed-instances.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-managed-instances.html
    """
    iam, ec2, ecs = ctx.client("iam"), ctx.client("ec2"), ctx.client("ecs")
    net = ctx.network()
    owner = ctx.unique_name("sim2real-xsvc-mitag-")
    iam_tags = [{"Key": _OWNER_TAG, "Value": owner}]

    instance_role = ctx.unique_name("sim2real-xsvc-mi-node-")
    instance_role_arn = iam.create_role(
        RoleName=instance_role, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"), Tags=iam_tags
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=instance_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=instance_role, PolicyName="agent", PolicyDocument=_AGENT_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=instance_role, PolicyName="agent"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=instance_role, Tags=iam_tags)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=instance_role), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=instance_role, RoleName=instance_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=instance_role, RoleName=instance_role), "NoSuchEntity"))
    profile_arn = iam.get_instance_profile(InstanceProfileName=instance_role)["InstanceProfile"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:instance-profile/{instance_role}",
                        profile_arn), f"instance profile ARN {profile_arn!r}"

    infra_role = ctx.unique_name("sim2real-xsvc-mi-infra-")
    infra_role_arn = iam.create_role(
        RoleName=infra_role, AssumeRolePolicyDocument=_trust("ecs.amazonaws.com"), Tags=iam_tags
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{infra_role}", infra_role_arn), (
        f"infrastructure role ARN {infra_role_arn!r}")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=infra_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=infra_role, PolicyName="provision",
                        PolicyDocument=_infra_policy(instance_role_arn))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=infra_role, PolicyName="provision"), "NoSuchEntity"))

    group_id = ec2.create_security_group(
        GroupName=owner, Description="sim2real managed instance tags, no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": iam_tags}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    subnets = net.subnet_ids[:2]

    cluster = ctx.unique_name("sim2real-xsvc-mi-cl-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": _OWNER_TAG, "value": owner}])["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster(ecs, cluster))
    assert re.fullmatch(rf"arn:aws[a-z-]*:ecs:{ctx.region}:{ctx.account}:cluster/{cluster}", cluster_arn), (
        f"cluster ARN {cluster_arn!r}")

    provider = ctx.unique_name("sim2real-xsvc-mi-cp-")
    propagated = ctx.unique_name("mark-")
    # The infrastructure role's inline policy can take a few seconds to be usable by ECS.
    for attempt in range(10):
        try:
            ecs.create_capacity_provider(
                name=provider, cluster=cluster,
                tags=[{"key": _OWNER_TAG, "value": owner}, {"key": "propagated", "value": propagated}],
                managedInstancesProvider={
                    "infrastructureRoleArn": infra_role_arn,
                    "propagateTags": "CAPACITY_PROVIDER",
                    "instanceLaunchTemplate": {
                        "ec2InstanceProfileArn": profile_arn,
                        "networkConfiguration": {"subnets": subnets, "securityGroups": [group_id]},
                        "instanceRequirements": {"vCpuCount": {"min": 1, "max": 2},
                                                 "memoryMiB": {"min": 1024, "max": 4096}},
                    },
                },
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ClientException", "InvalidParameterException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _delete_provider(ecs, ec2, provider, cluster))
    _wait_for(lambda: ecs.describe_capacity_providers(cluster=cluster)["capacityProviders"],
              lambda cps: any(c["name"] == provider and c["status"] == "ACTIVE" for c in cps),
              f"capacity provider {provider} ACTIVE", 300)

    family = ctx.unique_name("sim2real-xsvc-mi-td-")
    td_arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["MANAGED_INSTANCES"], networkMode="awsvpc",
        cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "900"]}],
        tags=[{"key": _OWNER_TAG, "value": owner}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, td_arn))

    started = ecs.run_task(
        cluster=cluster, taskDefinition=td_arn, count=1,
        capacityProviderStrategy=[{"capacityProvider": provider, "weight": 1}],
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [group_id]}},
    )
    assert started["failures"] == [], f"RunTask reported failures: {started['failures']!r}"
    task_arn = started["tasks"][0]["taskArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:ecs:{ctx.region}:{ctx.account}:task/{cluster}/[0-9a-f]{{32}}",
                        task_arn), f"task ARN {task_arn!r}"
    ctx.on_cleanup(lambda: _stop_task(ecs, cluster, task_arn))

    task = _wait_for(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0],
                     lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"), "task RUNNING", 900)
    assert task["lastStatus"] == "RUNNING", (
        f"the task stopped instead of running: {task.get('stoppedReason')!r}")
    assert task["capacityProviderName"] == provider, (
        f"task placed through {task.get('capacityProviderName')!r}, expected the managed provider")

    ci_arn = task["containerInstanceArn"]
    ci_match = re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{ctx.region}:{ctx.account}:container-instance/{cluster}/([0-9a-f]{{32}})",
        ci_arn)
    assert ci_match, f"container instance ARN {ci_arn!r}"
    container_instance = ecs.describe_container_instances(
        cluster=cluster, containerInstances=[ci_arn])["containerInstances"][0]
    instance_id = container_instance["ec2InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"container instance names EC2 instance {instance_id!r}")

    awaited = ("aws:ecs:clusterName", "aws:ecs:capacityProviderName", "aws:ecs:containerInstanceId",
               "aws:ec2:managed-launch", "propagated", "AmazonECSManaged", "AmazonECSCreated",
               "aws:ec2launchtemplate:id", "aws:ec2launchtemplate:version", "aws:ec2:fleet-id")
    instance = _wait_for(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0],
        lambda i: {t["Key"] for t in i.get("Tags", [])} >= set(awaited),
        "every system tag on the managed instance", 120)
    found = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}

    expected = {
        "aws:ecs:clusterName": cluster,
        "aws:ecs:capacityProviderName": provider,
        "aws:ecs:containerInstanceId": ci_match.group(1),
        "aws:ec2:managed-launch": "ecs-managed-instances",
        "propagated": propagated,
        "AmazonECSManaged": "true",
        "AmazonECSCreated": cluster_arn,
    }
    observed = {k: found.get(k) for k in expected}
    assert observed == expected, f"instance tags {observed!r}, expected {expected!r}"
    assert instance["SubnetId"] in subnets, (
        f"instance launched in subnet {instance['SubnetId']!r}, outside the provider's {subnets!r}")
    assert [g["GroupId"] for g in instance["SecurityGroups"]] == [group_id], (
        f"instance security groups {instance['SecurityGroups']!r}, expected only the provider's group")

    template_id = found.get("aws:ec2launchtemplate:id")
    assert template_id and template_id.startswith("lt-"), (
        f"no launch template system tag on the instance; tag keys {sorted(found)!r}")
    template = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"][0]
    assert template["LaunchTemplateId"] == template_id, f"described template {template!r}"
    version = found.get("aws:ec2launchtemplate:version")
    versions = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=[version])["LaunchTemplateVersions"]
    assert [str(v["VersionNumber"]) for v in versions] == [version], (
        f"template version tag {version!r} described as {versions!r}")

    fleet_id = found.get("aws:ec2:fleet-id")
    assert fleet_id and fleet_id.startswith("fleet-"), (
        f"no fleet system tag on the instance; tag keys {sorted(found)!r}")
    def fleet_instances(fleets: list) -> list:
        return [i for f in fleets for group in f.get("Instances", []) for i in group.get("InstanceIds", [])]

    fleets = _wait_for(lambda: ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"],
                       lambda fs: instance_id in fleet_instances(fs),
                       "fleet named by the tag listing the managed instance", 120)
    assert [f["FleetId"] for f in fleets] == [fleet_id], f"described fleets {fleets!r}"
    fleet_templates = [c["LaunchTemplateSpecification"] for f in fleets
                       for c in f.get("LaunchTemplateConfigs", [])]
    named = {"LaunchTemplateName": template["LaunchTemplateName"], "Version": version}
    assert fleet_templates == [named], (
        f"fleet launches from templates {fleet_templates!r}, expected only {named!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
