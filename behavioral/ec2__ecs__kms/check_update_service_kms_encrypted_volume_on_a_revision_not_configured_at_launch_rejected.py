"""update-service-kms-encrypted-volume-on-a-revision-not-configured-at-launch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-kms-encrypted-volume-on-a-revision-not-configured-at-launch-rejected"
GROUP = "ebs-volumes"
SERVICES = ["ec2", "ecs", "kms"]

# AWS-published Amazon Linux 2023 image, pinned by digest; the task only sleeps.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_VOLUME = "scratch"
_NOT_CONFIGURABLE = "Volume configuration provided but no matching configuredAtLaunch volume found in task definition."


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; on timeout raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _infrastructure_role(ctx, iam, key_arn: str) -> str:
    """A role ECS assumes to create, attach and delete task volumes encrypted with ``key_arn``."""
    name = ctx.unique_name("sim2real-xsvc-ebskms-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    task_created = {"ArnLike": {"aws:RequestTag/AmazonECSCreated": "arn:aws:ecs:*:*:task/*"}}
    statements = [
        {"Effect": "Allow", "Action": "ec2:CreateVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": task_created},
        {"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {**task_created, "StringEquals": {"ec2:CreateAction": "CreateVolume"}}},
        {"Effect": "Allow", "Action": ["ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"], "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"], "Resource": "arn:aws:ec2:*:*:instance/*"},
        {"Effect": "Allow", "Action": "ec2:DeleteVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:ResourceTag/AmazonECSCreated": "arn:aws:ecs:*:*:task/*"},
                       "StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:Decrypt"],
         "Resource": key_arn},
        {"Effect": "Allow", "Action": "kms:CreateGrant", "Resource": key_arn,
         "Condition": {"Bool": {"kms:GrantIsForAWSResource": "true"}}},
    ]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="task-volumes",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="task-volumes"),
                             "NoSuchEntity"))
    return arn


def _update_when_role_usable(ecs, **request) -> dict:
    """UpdateService, retried only while ECS cannot yet assume the just-created role."""
    for attempt in range(8):
        try:
            return ecs.update_service(**request)["service"]
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidParameterException" and err["Message"].startswith("ECS was unable to")) \
                    or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _volume_ids(ecs, cluster: str, service: str) -> list:
    """The EBS volume id of each running task of ``service``, read from its task attachments."""
    arns = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
    if not arns:
        return []
    found = []
    for task in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]:
        if task.get("lastStatus") != "RUNNING":
            return []
        for att in task.get("attachments", []):
            details = {d["name"]: d["value"] for d in att.get("details", [])}
            if "volumeId" in details:
                found.append(details["volumeId"])
    return found


def _volume_gone(ec2, volume_id: str) -> bool:
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return True
        raise
    return not vols or vols[0]["State"] == "deleted"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateService refuses an encrypted volume configuration for a revision whose volume is not
    configuredAtLaunch; on the configuredAtLaunch revision the task's EBS volume uses the given key.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/configure-ebs-volume.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-kms-encryption.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, after every volume made with the key is gone.
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                             "NotFoundException", "KMSInvalidStateException"))
    role_arn = _infrastructure_role(ctx, iam, key_arn)

    cluster = ctx.unique_name("sim2real-xsvc-ebskms-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-xsvc-ebskms-td-")
    revisions = []
    for at_launch in (False, True):
        volume = {"name": _VOLUME, "configuredAtLaunch": True} if at_launch else {"name": _VOLUME}
        arn = ecs.register_task_definition(
            family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
            containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                                   "command": ["sleep", "900"],
                                   "mountPoints": [{"sourceVolume": _VOLUME, "containerPath": "/scratch"}]}],
            volumes=[volume], tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException"))
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a), "ClientException"))
        revisions.append(arn)
    fixed, configurable = revisions

    net = ctx.network()
    service = ctx.unique_name("ebskms-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=fixed, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    seen_volumes: list = []

    def _drop_service() -> None:
        try:
            ecs.delete_service(cluster=cluster, service=service, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
                raise
        ecs.get_waiter("services_inactive").wait(
            cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
        for vid in seen_volumes:
            _until(lambda v=vid: _volume_gone(ec2, v), bool, "the task volume to be deleted", 300)

    ctx.on_cleanup(_drop_service)

    def _service() -> dict:
        return ecs.describe_services(cluster=cluster, services=[service])["services"][0]

    volume_config = [{"name": _VOLUME, "managedEBSVolume": {
        "encrypted": True, "kmsKeyId": key_arn, "sizeInGiB": 1, "volumeType": "gp3", "roleArn": role_arn,
        "tagSpecifications": [{"resourceType": "volume", "tags": [{"key": "sim2real", "value": CHECK}]}]}}]

    got = _refused(lambda: ecs.update_service(
        cluster=cluster, service=service, taskDefinition=fixed, volumeConfigurations=volume_config))
    assert got == ("InvalidParameterException", _NOT_CONFIGURABLE), (
        f"an encrypted volume for a revision whose volume is not configuredAtLaunch gave {got!r}"
    )
    kept = _service()
    assert kept["taskDefinition"] == fixed, "the refused update moved the service off its revision"
    assert not kept["deployments"][0].get("volumeConfigurations"), (
        f"the refused update stored a volume configuration: {kept['deployments'][0].get('volumeConfigurations')!r}"
    )

    _update_when_role_usable(ecs, cluster=cluster, service=service, taskDefinition=configurable,
                             desiredCount=1, volumeConfigurations=volume_config)
    volumes = _until(lambda: _volume_ids(ecs, cluster, service), lambda ids: len(ids) == 1,
                     "one running task with its EBS volume attached", 420)
    seen_volumes.extend(volumes)
    vol = ec2.describe_volumes(VolumeIds=volumes)["Volumes"][0]
    key = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert vol["Encrypted"] is True, "the task's EBS volume is not encrypted"
    assert vol.get("KmsKeyId") == key["Arn"], "the task's EBS volume is encrypted under a key other than the one given"
    assert vol["Size"] == 1 and vol["VolumeType"] == "gp3", (
        f"the task's EBS volume is {vol['Size']!r} GiB {vol['VolumeType']!r}, expected 1 GiB gp3"
    )
    stored = [d for d in _service()["deployments"] if d["status"] == "PRIMARY"][0]["volumeConfigurations"]
    assert stored[0]["managedEBSVolume"].get("kmsKeyId") == key_arn, (
        "the accepted volume configuration does not carry the key it was given"
    )

    ecs.update_service(cluster=cluster, service=service, desiredCount=0)
    _until(lambda: _volume_gone(ec2, volumes[0]), bool, "the stopped task's EBS volume to be deleted", 420)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
