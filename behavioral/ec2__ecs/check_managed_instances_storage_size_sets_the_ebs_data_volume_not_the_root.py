"""managed-instances-storage-size-sets-the-ebs-data-volume-not-the-root."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-storage-size-sets-the-ebs-data-volume-not-the-root"
GROUP = "storage"
SERVICES = ["ec2", "ecs"]

# AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
# A type with no instance store, so the configured EBS data volume is the one used.
_TYPE = "c5.large"
_DATA_GIB = 37

# What ECS answers while a role created moments ago is not yet usable by it.
_NOT_YET_USABLE = ("unable to assume", "ServiceAccessDeniedException", "AuthFailure")

_AGENT_ACTIONS = [
    ("ecs:DiscoverPollEndpoint", "*"),
    ("ecs:RegisterContainerInstance", "arn:aws:ecs:*:*:cluster/*"),
    ("ecs:SubmitAttachmentStateChanges", "arn:aws:ecs:*:*:cluster/*"),
    ("ecs:SubmitTaskStateChange", "arn:aws:ecs:*:*:cluster/*"),
    ("ecs:Poll", "arn:aws:ecs:*:*:container-instance/*"),
    ("ecs:StartTelemetrySession", "arn:aws:ecs:*:*:container-instance/*"),
    ("ecs:PutSystemLogEvents", "arn:aws:ecs:*:*:container-instance/*"),
]


def _fleet_policy(instance_role_arn):
    """What ECS needs to launch and tag instances for the provider, and nothing to terminate."""
    tagged = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
    owned = {"StringEquals": {"ec2:ResourceTag/AmazonECSManaged": "true"}}
    made = ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:volume/*",
            "arn:aws:ec2:*:*:network-interface/*"]
    shared = ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*",
              "arn:aws:ec2:*::image/*"]
    templates = "arn:aws:ec2:*:*:launch-template/*"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ec2:CreateLaunchTemplate", "Resource": templates,
         "Condition": tagged},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion",
                                       "ec2:ModifyLaunchTemplate"], "Resource": templates,
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "ecs.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": made + ["arn:aws:ec2:*:*:fleet/*"], "Condition": tagged},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": templates, "Condition": owned},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"], "Resource": shared},
        {"Effect": "Allow", "Action": "ec2:CreateVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": tagged},
        {"Effect": "Allow", "Action": "ec2:CreateTags",
         "Resource": made + ["arn:aws:ec2:*:*:fleet/*", templates],
         "Condition": {"StringEquals": {"ec2:CreateAction": [
             "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume"]}}},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates",
            "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstanceTypeOfferings",
            "ec2:DescribeAvailabilityZones", "ec2:DescribeSecurityGroups",
            "ec2:DescribeSubnets", "ec2:DescribeVpcs", "ec2:DescribeCapacityReservations"]},
    ]}


def _wait_for(probe, done, limit_s, what):
    """Call ``probe`` until ``done`` holds for its answer; raise naming the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        answer = probe()
        if done(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached within {limit_s:.0f}s; last {answer!r}")
        time.sleep(2.0)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trusting(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _instances_marked(ec2, mark):
    """Ids of the not-yet-terminated instances carrying the run's tag."""
    ids = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "tag:sim2real", "Values": [mark]},
                     {"Name": "instance-state-name",
                      "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}]):
        for res in page["Reservations"]:
            ids.extend(i["InstanceId"] for i in res["Instances"])
    return ids


def _live(ec2, mark, known):
    """The run's instances not yet terminated: by tag, and by the ids the run saw."""
    ids = set(_instances_marked(ec2, mark))
    if known:
        for res in ec2.describe_instances(InstanceIds=list(known))["Reservations"]:
            ids.update(i["InstanceId"] for i in res["Instances"]
                       if i["State"]["Name"] != "terminated")
    return sorted(ids)


def _provider(ecs, cluster, name):
    """The cluster's capacity provider called ``name``, or None once it or the cluster is gone."""
    token = None
    while True:
        kwargs = {"cluster": cluster, **({"nextToken": token} if token else {})}
        try:
            page = ecs.describe_capacity_providers(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundException":
                return None
            raise
        for row in page["capacityProviders"]:
            if row["name"] == name:
                return row
        token = page.get("nextToken")
        if not token:
            return None


def _gone(row):
    return row is None or row["status"] == "INACTIVE"


def _retire_provider(ecs, ec2, cluster, name, mark, known):
    """Delete the provider, then wait until it is gone and ECS has terminated its instances."""
    for attempt in range(10):
        if _gone(_provider(ecs, cluster, name)):
            break
        try:
            ecs.delete_capacity_provider(capacityProvider=name, cluster=cluster)
            break
        except ClientError as exc:
            # A provider still settling refuses the delete; wait for it, then delete once more.
            if exc.response["Error"]["Code"] != "UpdateInProgressException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    _wait_for(lambda: _live(ec2, mark, known), lambda ids: not ids, 600,
              "the provider's instances terminated")
    _wait_for(lambda: _provider(ecs, cluster, name), _gone, 300, "the provider deleted")


def _stop_tasks(ecs, cluster):
    arns = ecs.list_tasks(cluster=cluster)["taskArns"]
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    if arns:
        _wait_for(lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
                  lambda ts: all(t["lastStatus"] == "STOPPED" for t in ts), 300, "tasks STOPPED")


def _remove_group(ec2, group_id):
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _with_role_settled(call):
    """Run ``call``, retrying while ECS cannot yet use the newly created roles."""
    attempt = 0
    while True:
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] not in ("InvalidParameterException", "ClientException")
                    or not any(s in err.get("Message", "") for s in _NOT_YET_USABLE)
                    or attempt >= 9):
                raise
        time.sleep(min(2 ** attempt, 20))
        attempt += 1


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Managed Instances provider's storageSizeGiB sizes the EBS data volume of the instance ECS
    launches for a task, on a type with no instance store; the root volume keeps the size of its
    image's root mapping.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ManagedInstancesStorageConfiguration.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-mistor-")
    mark = [{"key": "sim2real", "value": base}]
    net = ctx.network()

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    subnets = [net.subnets[z] for z in net.availability_zones if z in offered]
    assert subnets, f"no zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"

    node = f"{base}-node"
    iam.create_role(RoleName=node, AssumeRolePolicyDocument=_trusting("ec2.amazonaws.com"),
                    Tags=[{"Key": "sim2real", "Value": base}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=node), "NoSuchEntity"))
    node_arn = iam.get_role(RoleName=node)["Role"]["Arn"]
    iam.put_role_policy(RoleName=node, PolicyName="agent", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in _AGENT_ACTIONS]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=node, PolicyName="agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node,
                                Tags=[{"Key": "sim2real", "Value": base}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=node),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))
    profile_arn = iam.get_instance_profile(InstanceProfileName=node)["InstanceProfile"]["Arn"]

    infra = f"{base}-infra"
    infra_arn = iam.create_role(
        RoleName=infra, AssumeRolePolicyDocument=_trusting("ecs.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": base}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=infra), "NoSuchEntity"))
    iam.put_role_policy(RoleName=infra, PolicyName="fleet",
                        PolicyDocument=json.dumps(_fleet_policy(node_arn)))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=infra, PolicyName="fleet"),
                             "NoSuchEntity"))

    group_id = ec2.create_security_group(
        GroupName=base, Description="sim2real managed instances without ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": base}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ec2, group_id))

    ecs.create_cluster(clusterName=base, tags=mark)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=base),
                             "ClusterNotFoundException"))

    provider = f"{base}-cp"
    seen = []
    ctx.on_cleanup(lambda: _retire_provider(ecs, ec2, base, provider, base, seen))
    _with_role_settled(lambda: ecs.create_capacity_provider(
        name=provider, cluster=base, tags=mark,
        managedInstancesProvider={
            "infrastructureRoleArn": infra_arn, "propagateTags": "CAPACITY_PROVIDER",
            "instanceLaunchTemplate": {
                "ec2InstanceProfileArn": profile_arn,
                "networkConfiguration": {"subnets": subnets, "securityGroups": [group_id]},
                "storageConfiguration": {"storageSizeGiB": _DATA_GIB},
                "instanceRequirements": {
                    "vCpuCount": {"min": 2, "max": 2}, "memoryMiB": {"min": 4096, "max": 4096},
                    "allowedInstanceTypes": [_TYPE]},
            }}))
    settled = _wait_for(lambda: _provider(ecs, base, provider),
                        lambda row: row and row.get("updateStatus") != "CREATE_IN_PROGRESS",
                        300, "the provider settled")
    assert (settled["status"], settled.get("updateStatus")) == ("ACTIVE", "CREATE_COMPLETE"), (
        f"provider is {settled['status']!r}/{settled.get('updateStatus')!r}")
    storage = settled["managedInstancesProvider"]["instanceLaunchTemplate"].get(
        "storageConfiguration")
    assert storage == {"storageSizeGiB": _DATA_GIB}, f"provider storage reads {storage!r}"

    taskdef = ecs.register_task_definition(
        family=base, networkMode="awsvpc", requiresCompatibilities=["MANAGED_INSTANCES"],
        cpu="256", memory="512",
        containerDefinitions=[{"name": "main", "image": _IMAGE, "essential": True,
                               "command": ["sh", "-c", "exec sleep 1800"]}],
        tags=mark,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda arn=taskdef: (ecs.deregister_task_definition(taskDefinition=arn),
                                        ecs.delete_task_definitions(taskDefinitions=[arn])))

    ctx.on_cleanup(lambda: _stop_tasks(ecs, base))
    started = ecs.run_task(
        cluster=base, taskDefinition=taskdef, count=1,
        capacityProviderStrategy=[{"capacityProvider": provider, "weight": 1}],
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnets,
                                                      "securityGroups": [group_id]}},
        tags=mark,
    )
    assert len(started["tasks"]) == 1, f"RunTask failures: {started['failures']!r}"
    task_arn = started["tasks"][0]["taskArn"]

    task = _wait_for(lambda: ecs.describe_tasks(cluster=base, tasks=[task_arn])["tasks"][0],
                     lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"), 900,
                     "the task RUNNING on a managed instance")
    assert task["lastStatus"] == "RUNNING", (
        f"task stopped: {task.get('stopCode')!r} {task.get('stoppedReason')!r}")
    host = ecs.describe_container_instances(
        cluster=base, containerInstances=[task["containerInstanceArn"]])["containerInstances"][0]
    instance_id = host["ec2InstanceId"]
    seen.append(instance_id)

    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    instance = reservations[0]["Instances"][0]
    assert instance["InstanceType"] == _TYPE, (
        f"the task's instance is {instance['InstanceType']!r}, the provider allows only {_TYPE!r}")
    root_device = instance["RootDeviceName"]
    by_device = {m["DeviceName"]: m["Ebs"]["VolumeId"]
                 for m in instance["BlockDeviceMappings"] if "Ebs" in m}
    assert root_device in by_device, f"no EBS mapping at the root device {root_device!r}"
    sizes = {v["VolumeId"]: v["Size"] for v in ec2.describe_volumes(
        VolumeIds=list(by_device.values()), IncludeManagedResources=True)["Volumes"]}
    data = {dev: sizes[vid] for dev, vid in by_device.items() if dev != root_device}
    assert list(data.values()) == [_DATA_GIB], (
        f"non-root EBS volumes by device {data!r}, expected one of {_DATA_GIB} GiB")
    image = ec2.describe_images(ImageIds=[instance["ImageId"]])["Images"]
    assert len(image) == 1, f"the instance's image {instance['ImageId']!r} reads {image!r}"
    image_root = {m["DeviceName"]: m.get("Ebs", {}).get("VolumeSize")
                  for m in image[0]["BlockDeviceMappings"]}.get(image[0]["RootDeviceName"])
    assert image_root not in (None, _DATA_GIB), f"the image's root volume size is {image_root!r}"
    root_size = sizes[by_device[root_device]]
    assert root_size == image_root, (
        f"root volume is {root_size} GiB, the image's root mapping is {image_root} GiB")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
