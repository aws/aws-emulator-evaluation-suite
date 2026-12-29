"""create-service-volume-configuration-on-a-volume-not-configured-at-launch-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-volume-configuration-on-a-volume-not-configured-at-launch-rejected"
GROUP = "services"
SERVICES = ["ecs"]

# An AWS-published base image; both services hold zero tasks, so it is never pulled.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459")
_DISK = "workdisk"
_NOT_CONFIGURABLE = ("Volume configuration provided but no matching configuredAtLaunch volume found in "
                     "task definition.")
_ECS_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_EBS_PERMISSIONS = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Action": ["ec2:CreateVolume", "ec2:DeleteVolume", "ec2:AttachVolume", "ec2:DetachVolume",
               "ec2:DescribeVolumes", "ec2:DescribeInstances", "ec2:DescribeAvailabilityZones",
               "ec2:CreateTags"],
    "Resource": "*"}]}


def _undo(call, *gone_codes: str):
    """Wrap a delete so that only the resource's own not-found codes count as already done."""

    def _run() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refused(call) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, ok, what: str, budget_s: float = 180.0):
    """Re-read until ``ok(value)``; raise naming the last value once the budget is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _infrastructure_role(ctx, iam) -> str:
    """A role ECS may assume to manage task volumes, with an inline EBS policy; returns its ARN."""
    role = ctx.unique_name("sim2real-ecscsv-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ECS_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned the role ARN {arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="task-volumes", PolicyDocument=json.dumps(_EBS_PERMISSIONS))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="task-volumes"),
                         "NoSuchEntity"))
    return arn


def _revision(ctx, ecs, family: str, configurable: bool) -> str:
    """Register a revision mounting ``_DISK``, configurable at launch or not; returns its ARN."""
    volume = {"name": _DISK, "configuredAtLaunch": True} if configurable else {"name": _DISK}
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "worker", "image": _IMAGE, "memory": 64, "essential": True,
                               "command": ["sleep", "60"],
                               "mountPoints": [{"sourceVolume": _DISK, "containerPath": "/work"}]}],
        volumes=[volume], tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=arn))
    assert re.fullmatch(rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/"
                        rf"{re.escape(family)}:\d+", arn), (
        f"RegisterTaskDefinition returned the revision ARN {arn!r}"
    )
    return arn


def _service_status(ecs, cluster: str, name: str):
    """The service's status, or the failure reason DescribeServices reports for it."""
    answer = ecs.describe_services(cluster=cluster, services=[name])
    if answer["services"]:
        return answer["services"][0]["status"]
    return answer["failures"][0]["reason"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a volume configuration for a task definition volume that is not
    configuredAtLaunch and creates no service; the revision marking it configurable is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-volumes.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")

    role_arn = _infrastructure_role(ctx, iam)
    cluster = ctx.unique_name("sim2real-ecscsv-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecscsv-td-")
    fixed = _revision(ctx, ecs, family, configurable=False)
    configurable = _revision(ctx, ecs, family, configurable=True)
    assert fixed != configurable, f"both registrations returned the same revision ARN {fixed!r}"
    volume_request = [{"name": _DISK, "managedEBSVolume": {
        "sizeInGiB": 1, "volumeType": "gp3", "roleArn": role_arn}}]

    def _create(name: str, task_definition: str):
        return ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=task_definition,
                                  desiredCount=0, launchType="EC2", volumeConfigurations=volume_request,
                                  tags=[{"key": "sim2real", "value": CHECK}])

    def _drop(name: str):
        def _run() -> None:
            _undo(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
                  "ServiceNotFoundException")()
            _until(lambda: _service_status(ecs, cluster, name), lambda s: s in ("INACTIVE", "MISSING"),
                   f"service {name} to be gone", budget_s=240.0)
        return _run

    refused_name = ctx.unique_name("sim2real-ecscsv-no-")
    # Registered before the call so that a target which wrongly accepts it still deletes the service.
    ctx.on_cleanup(_drop(refused_name))
    got = _refused(lambda: _create(refused_name, fixed))
    assert got == ("InvalidParameterException", _NOT_CONFIGURABLE), (
        f"a volume configuration for a volume not configured at launch was refused with {got!r}"
    )
    state = _service_status(ecs, cluster, refused_name)
    assert state == "MISSING", f"the refused CreateService still left a service reading {state!r}"

    accepted_name = ctx.unique_name("sim2real-ecscsv-ok-")
    ctx.on_cleanup(_drop(accepted_name))
    for attempt in range(8):
        try:
            created = _create(accepted_name, configurable)["service"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-created role is refused until IAM propagates it to ECS.
            if err["Code"] != "InvalidParameterException" or err["Message"] == _NOT_CONFIGURABLE or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))
    assert created["taskDefinition"] == configurable, (
        f"the accepted service runs revision {created['taskDefinition'].rsplit(':', 1)[-1]!r}"
    )
    status = _until(lambda: _service_status(ecs, cluster, accepted_name), lambda s: s != "MISSING",
                    f"service {accepted_name} to be readable")
    assert status == "ACTIVE", f"the accepted service reads {status!r}, not ACTIVE"
    read = ecs.describe_services(cluster=cluster, services=[accepted_name])["services"][0]
    primary = [d for d in read["deployments"] if d["status"] == "PRIMARY"]
    assert len(primary) == 1, f"the accepted service has {len(primary)} PRIMARY deployments"
    stored = [(v["name"], v["managedEBSVolume"]["sizeInGiB"], v["managedEBSVolume"]["roleArn"])
              for v in primary[0].get("volumeConfigurations", [])]
    assert stored == [(_DISK, 1, role_arn)], (
        f"the accepted service's deployment stores volume configurations {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
