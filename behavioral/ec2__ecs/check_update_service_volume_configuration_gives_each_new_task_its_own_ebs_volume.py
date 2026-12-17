"""update-service-volume-configuration-gives-each-new-task-its-own-ebs-volume."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-volume-configuration-gives-each-new-task-its-own-ebs-volume"
GROUP = "storage"
SERVICES = ["ec2", "ecs"]

# The AWS-published Amazon Linux 2023 image, pinned by its multi-architecture index digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_MOUNT = "/mnt/data"
_SIZE_GIB = 3
_TASKS = 2

# Least privilege for ECS to create, attach, detach and delete the volumes it tags as its own.
_VOLUME_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "ec2:CreateVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:RequestTag/AmazonECSCreated": "arn:aws:ecs:*:*:task/*"},
                       "StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:RequestTag/AmazonECSCreated": "arn:aws:ecs:*:*:task/*"},
                       "StringEquals": {"ec2:CreateAction": "CreateVolume",
                                        "aws:RequestTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow",
         "Action": ["ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeInstances"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"],
         "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"],
         "Resource": "arn:aws:ec2:*:*:instance/*"},
        {"Effect": "Allow", "Action": "ec2:DeleteVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:ResourceTag/AmazonECSCreated": "arn:aws:ecs:*:*:task/*"},
                       "StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
    ],
}


def _until(read, ok, budget_s, label, pause_s=2.0):
    """Repeat ``read`` until ``ok`` accepts its value; past ``budget_s`` raise with that value."""
    give_up = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last saw {seen!r}")
        time.sleep(pause_s)


def _ignoring(gone, action):
    """Run ``action`` at teardown; only the codes in ``gone`` mean there was nothing to remove."""

    def go():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _container(with_volume):
    spec = {"name": "app", "image": _IMAGE, "essential": True,
            "command": ["sh", "-c", "exec sleep 3600"]}
    if with_volume:
        spec["command"] = ["sh", "-c", f"echo written > {_MOUNT}/probe && exec sleep 3600"]
        spec["mountPoints"] = [{"sourceVolume": "data", "containerPath": _MOUNT}]
        # Healthy only when the path is its own mount and the write landed on it.
        spec["healthCheck"] = {
            "command": ["CMD-SHELL", f"grep -qs ' {_MOUNT} ' /proc/mounts && test -s {_MOUNT}/probe"],
            "interval": 5, "timeout": 3, "retries": 3,
        }
    return spec


def _service_tasks(ecs, cluster, service):
    arns = []
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, serviceName=service):
        arns.extend(page["taskArns"])
    if not arns:
        return []
    return ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]


def _volumes_tagged(ec2, value):
    rows = []
    for page in ec2.get_paginator("describe_volumes").paginate(
            Filters=[{"Name": "tag:sim2real", "Values": [value]}]):
        rows.extend(page["Volumes"])
    return rows


def _remove_service(ecs, ec2, cluster, service, mark):
    """Delete the service, then wait until its tasks stop and ECS has deleted their volumes."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _until(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
           lambda rows: all(r["status"] == "INACTIVE" for r in rows), 600, "service INACTIVE")
    _until(lambda: _volumes_tagged(ec2, mark), lambda rows: rows == [], 600,
           "the task volumes deleted", pause_s=5.0)


def _drop_group(ec2, group_id):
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
            time.sleep(min(2 ** (attempt + 1), 30))


def _ebs_volume_id(task):
    for att in task.get("attachments", []):
        details = {d["name"]: d.get("value") for d in att.get("details", [])}
        if "volumeId" in details:
            return details["volumeId"]
    return None


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateService volumeConfigurations makes ECS create one distinct EBS volume for each task
    of the new deployment, sized and tagged as configured, attached to that task and mounted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/configure-ebs-volume.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-volumes.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-svcebs-")
    net = ctx.network()
    subnet_id = net.subnet_ids[0]

    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(_ignoring({"NoSuchEntity"}, lambda: iam.delete_role(RoleName=name)))
    iam.put_role_policy(RoleName=name, PolicyName="volumes",
                        PolicyDocument=json.dumps(_VOLUME_ROLE_POLICY))
    ctx.on_cleanup(_ignoring({"NoSuchEntity"}, lambda: iam.delete_role_policy(
        RoleName=name, PolicyName="volumes")))
    role_arn = iam.get_role(RoleName=name)["Role"]["Arn"]

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real service tasks, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group_id))

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": name}])
    ctx.on_cleanup(_ignoring({"ClusterNotFoundException"},
                             lambda: ecs.delete_cluster(cluster=name)))

    common = {"family": name, "networkMode": "awsvpc", "requiresCompatibilities": ["FARGATE"],
              "cpu": "256", "memory": "512", "tags": [{"key": "sim2real", "value": name}]}
    plain = ecs.register_task_definition(containerDefinitions=[_container(False)], **common)[
        "taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda arn=plain: (ecs.deregister_task_definition(taskDefinition=arn),
                                      ecs.delete_task_definitions(taskDefinitions=[arn])))
    with_volume = ecs.register_task_definition(
        containerDefinitions=[_container(True)],
        volumes=[{"name": "data", "configuredAtLaunch": True}], **common,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda arn=with_volume: (ecs.deregister_task_definition(taskDefinition=arn),
                                            ecs.delete_task_definitions(taskDefinitions=[arn])))

    ecs.create_service(
        cluster=name, serviceName=name, taskDefinition=plain, desiredCount=_TASKS,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id], "securityGroups": [group_id], "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": name}],
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, ec2, name, name, name))

    first = _until(lambda: [t for t in _service_tasks(ecs, name, name)
                            if t["lastStatus"] == "RUNNING"],
                   lambda ts: len(ts) == _TASKS, 480, f"{_TASKS} first service tasks RUNNING")
    assert all(_ebs_volume_id(t) is None for t in first), (
        "a task started before any volume configuration carries a volume")

    ecs.update_service(
        cluster=name, service=name, taskDefinition=with_volume,
        volumeConfigurations=[{"name": "data", "managedEBSVolume": {
            "roleArn": role_arn, "volumeType": "gp3", "sizeInGiB": _SIZE_GIB,
            "filesystemType": "ext4",
            "tagSpecifications": [{"resourceType": "volume", "propagateTags": "NONE",
                                   "tags": [{"key": "sim2real", "value": name}]}],
        }}],
    )

    def healthy_new(tasks):
        return [t for t in tasks if t["taskDefinitionArn"] == with_volume
                and t["lastStatus"] == "RUNNING" and t.get("healthStatus") == "HEALTHY"]

    later = _until(lambda: healthy_new(_service_tasks(ecs, name, name)),
                   lambda ts: len(ts) == _TASKS, 600,
                   f"{_TASKS} tasks of the updated service RUNNING and HEALTHY")
    by_task = {t["taskArn"]: _ebs_volume_id(t) for t in later}
    assert all(by_task.values()), (
        f"{sum(1 for v in by_task.values() if not v)} of {_TASKS} updated tasks name no volume")
    assert len(set(by_task.values())) == _TASKS, (
        f"{_TASKS} tasks share {len(set(by_task.values()))} distinct volumes")

    # Every volume carrying the configured tag belongs to one task of the new deployment.
    tagged = _until(lambda: _volumes_tagged(ec2, name),
                    lambda rows: {v["VolumeId"] for v in rows} == set(by_task.values()), 120,
                    "the tagged volumes match the new tasks' volumes")
    zones = {t["taskArn"]: t["availabilityZone"] for t in later}
    for volume in tagged:
        labels = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
        owner = labels.get("AmazonECSCreated")
        assert owner in by_task, "a volume's AmazonECSCreated tag names no task of the deployment"
        assert by_task[owner] == volume["VolumeId"], (
            "a volume's AmazonECSCreated tag names a task attached to another volume")
        assert volume["Size"] == _SIZE_GIB, f"volume size {volume['Size']!r}, configured {_SIZE_GIB}"
        assert volume["VolumeType"] == "gp3", f"volume type {volume['VolumeType']!r}, configured gp3"
        assert volume["State"] == "in-use", f"a task's volume is {volume['State']!r}, not in-use"
        assert volume["AvailabilityZone"] == zones[owner], (
            f"volume zone {volume['AvailabilityZone']!r} differs from its task's {zones[owner]!r}")
        assert labels.get("AmazonECSManaged") == "true", (
            f"AmazonECSManaged tag is {labels.get('AmazonECSManaged')!r}, expected 'true'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
