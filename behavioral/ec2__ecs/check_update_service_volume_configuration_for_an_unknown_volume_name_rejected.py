"""update-service-volume-configuration-for-an-unknown-volume-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-volume-configuration-for-an-unknown-volume-name-rejected"
GROUP = "storage"
SERVICES = ["ec2", "ecs"]

# The AWS-published Amazon Linux 2023 image, pinned by its multi-architecture index digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_MOUNT = "/mnt/data"
_SIZE_GIB = 3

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


def _refusal(call):
    """``(code, message)`` of the refused ``call``; an accepted call fails the check instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateService refuses a volume configuration whose name matches no volume the task
    definition configures at launch, starts no deployment and creates no EBS volume.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceVolumeConfiguration.html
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
        cluster=name, serviceName=name, taskDefinition=plain, desiredCount=1,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id], "securityGroups": [group_id], "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": name}],
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, ec2, name, name, name))

    first = _until(lambda: _service_tasks(ecs, name, name),
                   lambda ts: any(t["lastStatus"] == "RUNNING" for t in ts), 480,
                   "the first service task RUNNING")
    first_task = next(t for t in first if t["lastStatus"] == "RUNNING")
    assert _ebs_volume_id(first_task) is None, (
        f"a task started before any volume configuration carries a volume: "
        f"{first_task.get('attachments')!r}")

    def volume_config(volume_name):
        return [{"name": volume_name, "managedEBSVolume": {
            "roleArn": role_arn, "volumeType": "gp3", "sizeInGiB": _SIZE_GIB,
            "tagSpecifications": [{"resourceType": "volume", "propagateTags": "NONE",
                                   "tags": [{"key": "sim2real", "value": name}]}],
        }}]

    before = ecs.describe_services(cluster=name, services=[name])["services"][0]
    unknown = "elsewhere"
    code, message = _refusal(lambda: ecs.update_service(
        cluster=name, service=name, taskDefinition=with_volume,
        volumeConfigurations=volume_config(unknown)))
    assert code == "InvalidParameterException", f"refusal code {code!r}"
    # The volume name the request made up sits between a fixed opening and a fixed tail.
    assert (message.startswith("The volume name '")
            and message.endswith("' in your request does not have a matching volume in your "
                                 "Task Definition that is configurable at launch.")
            and f"'{unknown}'" in message), f"refusal message {message!r}"

    after = ecs.describe_services(cluster=name, services=[name])["services"][0]
    assert after["taskDefinition"] == plain, (
        "the refused update still moved the service to the volume task definition")
    assert [d["id"] for d in after["deployments"]] == [d["id"] for d in before["deployments"]], (
        f"the refused update changed the deployments: {len(after['deployments'])} now")
    still = _service_tasks(ecs, name, name)
    assert first_task["taskArn"] in [t["taskArn"] for t in still if t["lastStatus"] == "RUNNING"], (
        "the running task was replaced although the update was refused")

    # The legal neighbour: the matching name is accepted and its task gets a volume.
    ecs.update_service(cluster=name, service=name, taskDefinition=with_volume,
                       volumeConfigurations=volume_config("data"))
    control = ecs.describe_services(cluster=name, services=[name])["services"][0]
    added = [d["id"] for d in control["deployments"]
             if d["id"] not in {b["id"] for b in before["deployments"]}]
    assert len(added) == 1, f"the accepted update added {len(added)} deployments, expected 1"

    def volume_tasks(tasks):
        return [t for t in tasks if t["taskDefinitionArn"] == with_volume
                and t["lastStatus"] == "RUNNING" and _ebs_volume_id(t)]

    _until(lambda: volume_tasks(_service_tasks(ecs, name, name)), bool, 600,
           "a task of the accepted update RUNNING with a volume")
    grown = _volumes_tagged(ec2, name)
    assert grown, "the accepted update's running task has no volume carrying the configured tag"
    owners = [{t["Key"]: t["Value"] for t in v.get("Tags", [])}.get("AmazonECSCreated")
              for v in grown]
    assert all(owners), "a tagged volume carries no AmazonECSCreated tag"
    started = {t["taskArn"]: t.get("startedBy")
               for t in ecs.describe_tasks(cluster=name, tasks=owners)["tasks"]}
    # Now that creation has taken effect, every tagged volume was made for the accepted update.
    assert all(started.get(o) == added[0] for o in owners), (
        f"{sum(1 for o in owners if started.get(o) != added[0])} of {len(owners)} tagged volumes "
        "belong to a task the accepted update did not start")
    assert all(v["Size"] == _SIZE_GIB for v in grown), (
        f"volume sizes {[v['Size'] for v in grown]!r}, configured {_SIZE_GIB}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
