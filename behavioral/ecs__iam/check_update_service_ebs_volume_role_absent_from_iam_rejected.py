"""update-service-ebs-volume-role-absent-from-iam-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-ebs-volume-role-absent-from-iam-rejected"
GROUP = "iam-roles"
SERVICES = ["ecs", "iam"]

_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux"
          "@sha256:8fc67cade8ce6958c944f6e6883efc4122a95ee0094c30ff925ac9621c0fcabb")
_IAM_TAGS = [{"Key": "sim2real", "Value": "ecs-ebs-infra-role"}]
_ECS_TAGS = [{"key": "sim2real", "value": "ecs-ebs-infra-role"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_family(ecs, family: str) -> None:
    arns = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE")["taskDefinitionArns"]
    if inactive:
        ecs.delete_task_definitions(taskDefinitions=inactive)


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Delete the service and wait until it is INACTIVE, so its role outlives it."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _register(ecs, family: str, **extra) -> str:
    return ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
        memory="512", tags=_ECS_TAGS, **extra,
    )["taskDefinition"]["taskDefinitionArn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateService refuses an EBS volume whose infrastructure role ARN names no IAM role, leaving
    the deployment as it was; once IAM holds that role, the identical update is deployed with it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    awsvpc = {"subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id]}

    cluster = ctx.unique_name("sim2real-xsvc-ebs-")
    cluster_arn = ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    partition = cluster_arn.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-ebs-infra-")
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    # Registered before the service, so the service is gone before its role is removed.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="volumes"),
                             "NoSuchEntity"))

    plain_family = ctx.unique_name("sim2real-xsvc-ebs-plain-")
    plain = _register(ecs, plain_family, containerDefinitions=[
        {"name": "app", "image": _IMAGE, "essential": True}])
    ctx.on_cleanup(lambda: _drop_family(ecs, plain_family))
    vol_family = ctx.unique_name("sim2real-xsvc-ebs-vol-")
    with_volume = _register(
        ecs, vol_family,
        containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True,
                               "mountPoints": [{"sourceVolume": "scratch", "containerPath": "/scratch"}]}],
        volumes=[{"name": "scratch", "configuredAtLaunch": True}])
    ctx.on_cleanup(lambda: _drop_family(ecs, vol_family))

    service = ctx.unique_name("sim2real-xsvc-ebs-svc-")
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=plain, desiredCount=0,
                       launchType="FARGATE", networkConfiguration={"awsvpcConfiguration": awsvpc},
                       tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    def update():
        return ecs.update_service(
            cluster=cluster, service=service, taskDefinition=with_volume,
            volumeConfigurations=[{"name": "scratch",
                                   "managedEBSVolume": {"roleArn": role_arn, "sizeInGiB": 1}}])

    code, message = _refusal(update)
    message = message or ""
    assert code == "InvalidParameterException" and role_arn in message, (
        f"a volume role IAM does not hold was answered {(code, message)!r}")
    assert message.startswith("ECS was unable to assume the configured ECS Infrastructure Role '") and (
        message.endswith("'. Please verify that the role being passed has the proper trust "
                         "relationship with Amazon ECS.")), f"the refusal reads {message!r}"
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    assert svc["taskDefinition"] == plain, "the refused update changed the service's task definition"
    assert [d.get("volumeConfigurations") for d in svc["deployments"]] == [None], (
        f"the refused update left deployments {svc['deployments']!r}")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_IAM_TAGS)
    assert created["Role"]["Arn"] == role_arn, "IAM minted another ARN for the named role"
    iam.put_role_policy(RoleName=role, PolicyName="volumes", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["ec2:CreateVolume", "ec2:AttachVolume", "ec2:DetachVolume", "ec2:DeleteVolume",
                       "ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones", "ec2:DescribeInstances",
                       "ec2:CreateTags"],
            "Resource": "*"}]}))

    # The new role and its policy propagate through IAM before ECS can use them: retry only the
    # refusals that propagation explains.
    for attempt in range(10):
        try:
            update()
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message") or "")
            settling = (err[0] == "InvalidParameterException" and role_arn in err[1]) or (
                err[0] == "InvalidParameterException"
                and err[1].startswith("ECS was unable to list availability zones in your account."))
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    deadline = time.monotonic() + 60
    while True:
        svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
        primary = [d for d in svc["deployments"] if d["status"] == "PRIMARY"]
        if primary and primary[0]["taskDefinition"] == with_volume:
            break
        assert time.monotonic() < deadline, f"the update never became primary: {svc['deployments']!r}"
        time.sleep(2)
    volumes = primary[0].get("volumeConfigurations") or []
    assert [v["name"] for v in volumes] == ["scratch"], f"primary deployment volumes are {volumes!r}"
    assert volumes[0]["managedEBSVolume"]["roleArn"] == role_arn, (
        "the deployed volume names another infrastructure role")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
