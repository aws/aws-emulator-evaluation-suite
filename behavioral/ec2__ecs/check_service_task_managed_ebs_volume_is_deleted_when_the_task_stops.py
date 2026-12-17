"""service-task-managed-ebs-volume-is-deleted-when-the-task-stops."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-task-managed-ebs-volume-is-deleted-when-the-task-stops"
GROUP = "ebs-volumes"
SERVICES = ["ec2", "ecs"]

# An AWS-published Amazon Linux image, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_GIB = 2
# The permissions ECS uses to create, attach, detach and delete the volumes it manages for a task.
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateManaged",
            "Effect": "Allow",
            "Action": ["ec2:CreateVolume", "ec2:CreateTags"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}},
        },
        {
            "Sid": "UseManaged",
            "Effect": "Allow",
            "Action": ["ec2:AttachVolume", "ec2:DetachVolume", "ec2:DeleteVolume"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}},
        },
        {
            "Sid": "AttachToHosts",
            "Effect": "Allow",
            "Action": ["ec2:AttachVolume", "ec2:DetachVolume"],
            "Resource": "arn:aws:ec2:*:*:instance/*",
        },
        {
            "Sid": "Read",
            "Effect": "Allow",
            "Action": ["ec2:DescribeVolumes", "ec2:DescribeInstances", "ec2:DescribeAvailabilityZones"],
            "Resource": "*",
        },
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``, bounded by ``cap_s`` and the runner's time; raise otherwise."""
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {cap_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _volume_state(ec2, volume_id: str) -> str:
    """The volume's state, or ``"absent"`` once EC2 no longer knows the id."""
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "absent"
        raise
    return vols[0]["State"] if vols else "absent"


def _infrastructure_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="managed-volumes", PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="managed-volumes"),
                             "NoSuchEntity"))
    return arn


def _delete_service(ctx, ec2, ecs, cluster: str, service: str, seen: list) -> None:
    """Delete the service, wait until its tasks stop, then until every volume they held is gone."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    _poll(ctx, lambda: ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"],
          lambda arns: not arns, "service tasks stopped", 600)
    for volume_id in seen:
        _poll(ctx, lambda v=volume_id: _volume_state(ec2, v), lambda s: s in ("absent", "deleted"),
              f"volume {volume_id} deleted", 600)


def _delete_group(ec2, group: str) -> None:
    """Delete the group, waiting with backoff while a task's network interface still holds it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service's task gets its own ECS-managed EBS volume, which EC2 holds attached while the task
    runs; a service volume has no termination policy, so EC2 deletes it once that task stops.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-volumes.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-svcvol-")
    net = ctx.network()
    subnet = net.subnet_ids[0]

    role_arn = _infrastructure_role(ctx, iam, name)

    group = ec2.create_security_group(
        GroupName=name, Description="sim2real service task group, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned GroupId {group!r}"

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    family = ecs.register_task_definition(
        family=name, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        volumes=[{"name": "data", "configuredAtLaunch": True}],
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True,
            "command": ["sh", "-c", "echo sim2real > /data/mark && sleep 900"],
            "mountPoints": [{"sourceVolume": "data", "containerPath": "/data"}],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: (ecs.deregister_task_definition(taskDefinition=family),
                                      ecs.delete_task_definitions(taskDefinitions=[family])),
                             "ClientException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/{re.escape(name)}:\d+",
        family), f"RegisterTaskDefinition returned ARN {family!r}"

    seen: list[str] = []
    ctx.on_cleanup(lambda: _delete_service(ctx, ec2, ecs, name, name, seen))
    for attempt in range(10):
        try:
            ecs.create_service(
                cluster=name, serviceName=name, taskDefinition=family, desiredCount=1, launchType="FARGATE",
                networkConfiguration={"awsvpcConfiguration": {
                    "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "ENABLED"}},
                volumeConfigurations=[{"name": "data", "managedEBSVolume": {
                    "roleArn": role_arn, "sizeInGiB": _GIB, "volumeType": "gp3",
                    "tagSpecifications": [{"resourceType": "volume",
                                           "tags": [{"key": "sim2real", "value": CHECK}]}],
                }}],
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # A new role is not assumable by ECS until IAM has propagated it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "unable to assume" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    described = ecs.describe_services(cluster=name, services=[name])["services"][0]
    managed = described["deployments"][0]["volumeConfigurations"][0]["managedEBSVolume"]
    assert "terminationPolicy" not in managed, (
        f"a service volume configuration carries no termination policy, got {managed!r}"
    )

    task_arn = _poll(ctx, lambda: ecs.list_tasks(cluster=name, serviceName=name)["taskArns"],
                     bool, "the service started a task", 600)[0]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task/{re.escape(name)}/[0-9a-f]{{32}}",
        task_arn), f"ListTasks returned task ARN {task_arn!r}"
    task = _poll(ctx, lambda: ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0],
                 lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"), "the task reached RUNNING", 900)
    assert task["lastStatus"] == "RUNNING", (
        f"the task stopped before running: {task.get('stoppedReason')!r} {task.get('stopCode')!r}"
    )
    ebs = [a for a in task["attachments"] if a["type"] == "AmazonElasticBlockStorage"]
    assert len(ebs) == 1, f"expected one EBS attachment on the task, got {task['attachments']!r}"
    details = {d["name"]: d["value"] for d in ebs[0]["details"]}
    volume_id = details.get("volumeId", "")
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"the attachment names volume {volume_id!r}"
    seen.append(volume_id)

    volume = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    assert volume["State"] == "in-use", f"EC2 reports the running task's volume as {volume['State']!r}"
    assert volume["Size"] == _GIB, f"EC2 reports {volume['Size']!r} GiB, the service asked for {_GIB}"
    assert volume["VolumeType"] == "gp3", f"EC2 reports volume type {volume['VolumeType']!r}"
    volume_tags = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
    assert volume_tags.get("sim2real") == CHECK, f"the configured tag is missing from {volume_tags!r}"
    assert volume_tags.get("AmazonECSManaged") == "true", f"the ECS-managed tag is missing: {volume_tags!r}"

    ecs.update_service(cluster=name, service=name, desiredCount=0)
    stopped = _poll(ctx, lambda: ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0],
                    lambda t: t["lastStatus"] == "STOPPED", "the task stopped", 600)
    assert stopped["desiredStatus"] == "STOPPED", f"the stopped task wants {stopped['desiredStatus']!r}"

    final = _poll(ctx, lambda: _volume_state(ec2, volume_id), lambda s: s in ("absent", "deleted"),
                  "the stopped task's volume was deleted", 600)
    assert final in ("absent", "deleted"), f"the volume ended {final!r}"

    code, message = _error(lambda: ec2.create_tags(
        Resources=[volume_id], Tags=[{"Key": "sim2real-after", "Value": "1"}]))
    assert (code, message) == ("InvalidVolume.NotFound", f"The volume '{volume_id}' does not exist."), (
        f"tagging the deleted volume answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
