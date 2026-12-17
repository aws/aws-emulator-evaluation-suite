"""update-service-ebs-volume-without-role-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-ebs-volume-without-role-arn-rejected"
GROUP = "services"
SERVICES = ["ecs"]

_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459")
_VOLUME = "scratch"
_NO_ROLE_MESSAGE = ("An ECS Infrastructure Role is required for ECS managed EBS volumes. "
                    "Specify a roleArn in the managedEBSVolume configuration and try again.")
_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_VOLUME_POLICY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Action": ["ec2:CreateVolume", "ec2:AttachVolume", "ec2:DetachVolume", "ec2:DeleteVolume",
               "ec2:DescribeVolumes", "ec2:DescribeInstances", "ec2:DescribeAvailabilityZones",
               "ec2:CreateTags"],
    "Resource": "*"}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 180.0, step_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(step_s)


def _volume_role(ctx, iam) -> str:
    """An infrastructure role ECS may assume for service volumes, with an inline EBS policy."""
    name = ctx.unique_name("sim2real-ecsebs-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="volumes", PolicyDocument=json.dumps(_VOLUME_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="volumes"),
                             "NoSuchEntity"))
    return arn


def _register(ctx, ecs, family: str, with_volume: bool) -> str:
    container = {"name": "main", "image": _IMAGE, "memory": 64, "essential": True,
                 "command": ["/bin/sh", "-c", "echo idle"]}
    extra = {}
    if with_volume:
        container["mountPoints"] = [{"sourceVolume": _VOLUME, "containerPath": "/data"}]
        extra["volumes"] = [{"name": _VOLUME, "configuredAtLaunch": True}]
    arn = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[container], tags=[{"key": "sim2real", "value": CHECK}], **extra,
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
        if failures:
            raise AssertionError(f"task definition {arn} was not deleted: {failures!r}")

    ctx.on_cleanup(_retire)
    return arn


def _update_once_role_assumable(ecs, **request) -> None:
    """UpdateService, retried while a just-created role is not yet assumable by ECS (IAM propagation)."""
    for attempt in range(8):
        try:
            ecs.update_service(**request)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            # Until the role propagates ECS either cannot assume it or its session is not yet valid.
            unassumable = (err["Code"] == "InvalidParameterException"
                           and err["Message"].startswith("ECS was unable to"))
            if not unassumable or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _service(ecs, cluster: str, name: str) -> dict:
    found = ecs.describe_services(cluster=cluster, services=[name])["services"]
    assert len(found) == 1, f"DescribeServices for {name} returned {len(found)} services"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateService refuses a managed EBS volume configuration that names no infrastructure roleArn
    and leaves the service on its old revision; the same update with the role is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
    """
    ecs = ctx.client("ecs")
    # The role is a required member, so the request is sent unvalidated to reach the service's own check.
    raw_ecs = ctx.client("ecs", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_arn = _volume_role(ctx, iam)
    cluster = ctx.unique_name("sim2real-ecsebs-cl-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecsebs-td-")
    plain = _register(ctx, ecs, family, with_volume=False)
    with_volume = _register(ctx, ecs, family, with_volume=True)

    name = ctx.unique_name("sim2real-ecsebs-svc-")
    ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=plain, desiredCount=0,
                       launchType="EC2", tags=[{"key": "sim2real", "value": CHECK}])

    def _delete_service() -> None:
        try:
            ecs.delete_service(cluster=cluster, service=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceNotFoundException":
                raise
        _wait_for(lambda: _service(ecs, cluster, name)["status"], lambda s: s == "INACTIVE",
                  f"service {name} INACTIVE", budget_s=300.0)

    ctx.on_cleanup(_delete_service)
    assert _service(ecs, cluster, name)["taskDefinition"] == plain, "the new service is not on its first revision"

    got = _refusal(lambda: raw_ecs.update_service(
        cluster=cluster, service=name, taskDefinition=with_volume,
        volumeConfigurations=[{"name": _VOLUME, "managedEBSVolume": {"sizeInGiB": 1, "volumeType": "gp3"}}],
    ))
    assert got == ("InvalidParameterException", _NO_ROLE_MESSAGE), (
        f"a managed EBS volume configuration without roleArn was refused with {got!r}"
    )
    kept = _service(ecs, cluster, name)
    assert kept["taskDefinition"] == plain, (
        f"the refused update still moved the service to revision {kept['taskDefinition'].rsplit(':', 1)[-1]!r}"
    )
    assert not kept.get("volumeConfigurations"), (
        f"the refused update still stored a volume configuration: {kept.get('volumeConfigurations')!r}"
    )

    _update_once_role_assumable(ecs, cluster=cluster, service=name, taskDefinition=with_volume,
                                volumeConfigurations=[{"name": _VOLUME, "managedEBSVolume": {
                                    "sizeInGiB": 1, "volumeType": "gp3", "roleArn": role_arn}}])
    moved = _wait_for(lambda: _service(ecs, cluster, name), lambda s: s["taskDefinition"] == with_volume,
                      "service on the revision with the configured-at-launch volume")
    deployment = [d for d in moved["deployments"] if d["status"] == "PRIMARY"]
    assert len(deployment) == 1, f"expected one PRIMARY deployment, got {moved['deployments']!r}"
    volumes = deployment[0].get("volumeConfigurations", [])
    assert [v["name"] for v in volumes] == [_VOLUME], f"the accepted update stored volumes {volumes!r}"
    stored = volumes[0]["managedEBSVolume"]
    assert stored.get("roleArn") == role_arn, "the accepted volume configuration does not carry the role it was given"
    assert stored.get("sizeInGiB") == 1, f"the accepted volume configuration stored size {stored.get('sizeInGiB')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
