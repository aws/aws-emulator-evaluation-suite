"""ecs-awslogs-driver-creates-log-stream-in-cloudwatch."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ecs-awslogs-driver-creates-log-stream-in-cloudwatch"
GROUP = "resource-binding"
SERVICES = ["cloudwatch", "ecr", "ecs", "logs"]

_NET_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_ECS_TAGS = [
    {"key": "sim2real:managed", "value": "true"},
    {"key": "sim2real:prefix", "value": "sim2real-behav"},
]
_LOGS_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR, ECS and CloudWatch Logs call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The ECS awslogs driver creates a log stream in the configured CloudWatch Logs
    group when the container starts, and the container's stdout is delivered into it."""
    subnet_id, sg_id = _fargate_network(ctx)
    image = _push_test_image(ctx, ctx.unique_name("sim2real-ecrimg-"), tag="v1")
    role_arn = _create_execution_role(ctx, ctx.unique_name("sim2real-execrole-"), allow_ecr=True, allow_logs=True)

    cluster_arn = _create_cluster(ctx, ctx.unique_name("sim2real-cluster-"))
    log_group = ctx.unique_name("/sim2real/ecs-awslogs-")
    marker = ctx.unique_name("sim2real-marker-")
    task_def_arn = _register_task_def(
        ctx,
        ctx.unique_name("sim2real-taskdef-"),
        image["uri"],
        role_arn,
        command=["sh", "-c", f"echo {marker} && sleep 60"],
        log_group=log_group,
    )

    task_arn, task = _run_task_until_running(ctx, cluster_arn, task_def_arn, subnet_id, sg_id)
    assert task["lastStatus"] == "RUNNING", f"task did not reach RUNNING: {task.get('stoppedReason')}"

    task_id = task_arn.split("/")[-1]
    expected_stream = f"ecs/app/{task_id}"

    logs = ctx.client("logs")

    def _stream_exists() -> dict[str, Any] | None:
        resp = logs.describe_log_streams(logGroupName=log_group, logStreamNamePrefix=expected_stream)
        streams = resp.get("logStreams", [])
        return streams[0] if streams else None

    stream = _poll_until(lambda: _stream_exists(), lambda s: s is not None, timeout_s=90, interval_s=3)
    assert stream is not None and stream["logStreamName"] == expected_stream, (
        f"expected log stream {expected_stream!r} in group {log_group!r}, got {stream}"
    )

    def _has_marker() -> list[dict[str, Any]]:
        return logs.get_log_events(logGroupName=log_group, logStreamName=expected_stream, startFromHead=True).get(
            "events", []
        )

    events = _poll_until(_has_marker, lambda evts: any(marker in e["message"] for e in evts), timeout_s=60, interval_s=3)
    assert any(marker in e["message"] for e in events), (
        f"expected marker {marker!r} in delivered log events, got {[e['message'] for e in events]}"
    )


def _poll_until(probe, predicate, timeout_s: float = 60, interval_s: float = 3):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition never became true within {timeout_s}s; last={last}")


def _fargate_network(ctx) -> tuple[str, str]:
    """Return (subnet_id, sg_id) for launching a Fargate (awsvpc) task.

    On real AWS the account's default VPC can carry a dangling DHCP option set
    (DhcpOptionsId "default" -> InvalidDhcpOptionID.NotFound), which makes every
    Fargate task fail at launch with stopCode TaskFailedToStart ("Unexpected EC2
    error while getting DHCP options for VPC ..."). A dedicated VPC is provisioned
    instead -- a freshly created VPC auto-associates a valid DHCP option set --
    with a public subnet + internet gateway + default route so the task can pull
    its image.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.199.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _NET_TAGS}],
    )["Vpc"]["VpcId"]
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    az = ec2.describe_availability_zones()["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.199.0.0/25",
        AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _NET_TAGS}],
    )["Subnet"]["SubnetId"]
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _NET_TAGS}]
    )["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    rt_id = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"][0][
        "RouteTableId"
    ]
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    sg_id = next(
        sg["GroupId"]
        for sg in ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
        if sg["GroupName"] == "default"
    )

    def _teardown_network():
        deadline = time.monotonic() + 540
        # Fargate ENIs linger briefly after a task stops and block subnet deletion;
        # the task-stop cleanup is registered LATER and so runs FIRST under LIFO.
        while time.monotonic() < deadline:
            enis = ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]).get(
                "NetworkInterfaces", []
            )
            if not enis:
                break
            time.sleep(10)
        while True:
            try:
                ec2.delete_subnet(SubnetId=subnet_id)
                break
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "InvalidSubnetID.NotFound":
                    break
                if time.monotonic() >= deadline:
                    raise
                time.sleep(10)
        try:
            ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in (
                "Gateway.NotAttached",
                "InvalidInternetGatewayID.NotFound",
            ):
                raise
        try:
            ec2.delete_internet_gateway(InternetGatewayId=igw_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidInternetGatewayID.NotFound":
                raise
        while True:
            try:
                ec2.delete_vpc(VpcId=vpc_id)
                break
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "InvalidVpcID.NotFound":
                    break
                if time.monotonic() >= deadline:
                    raise
                time.sleep(10)

    ctx.on_cleanup(_teardown_network)
    return subnet_id, sg_id


_BASE_IMAGE = "public.ecr.aws/docker/library/busybox:latest"


def _public_base_image(ctx, image: str, platform: str = "linux/amd64") -> tuple[bytes, dict[str, bytes]]:
    """A public base image as an image manifest and its blobs. The local docker daemon pulls and
    saves the image; each layer is gzip-compressed (mtime 0), so the config's diff ids hold."""
    require_tools("docker")
    env = ctx.subprocess_env()
    # side-channel: the docker daemon pulls the public base image whose programs the check runs
    pull = ["docker", "pull", "--quiet", "--platform", platform, image]
    subprocess.run(pull, env=env, check=True, capture_output=True, timeout=600)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "image.tar")
        save = ["docker", "save", "--output", path, image]
        subprocess.run(save, env=env, check=True, capture_output=True, timeout=600)
        with tarfile.open(path) as tar:
            entry = json.load(tar.extractfile("manifest.json"))[0]
            config = tar.extractfile(entry["Config"]).read()
            layers = []
            for name in entry["Layers"]:
                data = tar.extractfile(name).read()
                layers.append(data if data[:2] == b"\x1f\x8b" else gzip.compress(data, mtime=0))

    def _ref(media_type: str, data: bytes) -> dict:
        return {"mediaType": media_type, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}

    config_ref = _ref("application/vnd.docker.container.image.v1+json", config)
    layer_refs = [_ref("application/vnd.docker.image.rootfs.diff.tar.gzip", data) for data in layers]
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": config_ref,
        "layers": layer_refs,
    }
    blobs = {config_ref["digest"]: config, **{ref["digest"]: data for ref, data in zip(layer_refs, layers)}}
    return json.dumps(manifest).encode(), blobs


def _push_test_image(ctx, repo_name: str, tag: str = "latest") -> dict[str, str]:
    """Push a real, runnable busybox image into a private ECR repo using only the ECR
    layer-upload API (InitiateLayerUpload/UploadLayerPart/CompleteLayerUpload/PutImage), from
    blobs the local docker daemon pulled and saved."""
    ecr = ctx.client("ecr")
    ecr.create_repository(repositoryName=repo_name, imageTagMutability="MUTABLE", tags=_NET_TAGS)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]["repositoryUri"]

    manifest_bytes, blobs = _public_base_image(ctx, _BASE_IMAGE)
    manifest = json.loads(manifest_bytes)
    accept = manifest["mediaType"]

    def _fetch_blob(digest: str) -> bytes:
        return blobs[digest]

    def _upload_blob(digest: str, data: bytes) -> None:
        avail = ecr.batch_check_layer_availability(repositoryName=repo_name, layerDigests=[digest])
        layers = avail.get("layers", [])
        if layers and layers[0].get("layerAvailability") == "AVAILABLE":
            return
        up = ecr.initiate_layer_upload(repositoryName=repo_name)
        ecr.upload_layer_part(
            repositoryName=repo_name,
            uploadId=up["uploadId"],
            partFirstByte=0,
            partLastByte=len(data) - 1,
            layerPartBlob=data,
        )
        ecr.complete_layer_upload(repositoryName=repo_name, uploadId=up["uploadId"], layerDigests=[digest])

    config_digest = manifest["config"]["digest"]
    _upload_blob(config_digest, _fetch_blob(config_digest))
    for layer in manifest["layers"]:
        _upload_blob(layer["digest"], _fetch_blob(layer["digest"]))

    put_resp = ecr.put_image(
        repositoryName=repo_name,
        imageManifest=manifest_bytes.decode(),
        imageTag=tag,
        imageManifestMediaType=manifest.get("mediaType", accept),
    )
    digest = put_resp["image"]["imageId"]["imageDigest"]
    dest = f"{repo_uri}:{tag}"
    return {"uri": dest, "repo_uri": repo_uri, "digest": digest}


def _create_execution_role(ctx, name: str, allow_ecr: bool = True, allow_logs: bool = True) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_NET_TAGS)["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))

    statements: list[dict[str, Any]] = []
    if allow_ecr:
        statements.append(
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                ],
                "Resource": "*",
            }
        )
    if allow_logs:
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:CreateLogGroup"],
                "Resource": "*",
            }
        )
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="inline-exec-policy",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
    return role["Arn"]


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _delete_cluster(ecs, name: str) -> None:
    # stop_task is async: DeleteCluster can race a task still transitioning out of RUNNING and
    # raise ClusterContainsTasksException. Bounded retry, not an unconditional sleep. The task's
    # default 30s SIGTERM grace period means this can legitimately take close to a minute.
    deadline = time.monotonic() + 60
    while True:
        try:
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ClusterContainsTasksException" or time.monotonic() >= deadline:
                raise
            time.sleep(3)


def _create_cluster(ctx, name: str) -> str:
    ecs = ctx.client("ecs")
    cluster = ecs.create_cluster(clusterName=name, tags=_ECS_TAGS)["cluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ecs, name))
    return cluster["clusterArn"]


def _register_task_def(
    ctx,
    family: str,
    image_uri: str,
    exec_role_arn: str,
    command: list[str],
    log_group: str | None = None,
) -> str:
    ecs = ctx.client("ecs")
    container: dict[str, Any] = {
        "name": "app",
        "image": image_uri,
        "essential": True,
        "command": command,
    }
    if log_group:
        logs = ctx.client("logs")
        logs.create_log_group(logGroupName=log_group, tags=_LOGS_TAGS)
        ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=log_group))
        container["logConfiguration"] = {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": log_group,
                "awslogs-region": ctx.region,
                "awslogs-stream-prefix": "ecs",
            },
        }
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=exec_role_arn,
        containerDefinitions=[container],
        tags=_ECS_TAGS,
    )["taskDefinition"]
    # LIFO cleanup order: deregister (registered second) must run before delete (registered first) --
    # a task definition can only be deleted once it is INACTIVE.
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[resp["taskDefinitionArn"]]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=resp["taskDefinitionArn"]))
    return resp["taskDefinitionArn"]


def _run_task(
    ctx, cluster_arn: str, task_def_arn: str, subnet_id: str, sg_id: str, timeout_s: float = 90.0, interval_s: float = 5.0
) -> str:
    """RunTask against a just-created execution role can raise ClientException("ECS was unable
    to assume the role ...") because the role has not yet propagated through STS -- confirmed on
    real AWS, where this is the actual failure mode (RunTask raises; the task never gets far
    enough to report a stoppedReason). Retry that specific, named error bounded by timeout_s;
    any other error is a real failure and is raised immediately."""
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last_err: Any = None
    while True:
        try:
            resp = ecs.run_task(
                cluster=cluster_arn,
                taskDefinition=task_def_arn,
                launchType="FARGATE",
                count=1,
                networkConfiguration={
                    "awsvpcConfiguration": {
                        "subnets": [subnet_id],
                        "securityGroups": [sg_id],
                        "assignPublicIp": "ENABLED",
                    }
                },
            )
        except ClientError as exc:
            last_err = exc
            if "unable to assume the role" not in str(exc).lower() or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)
            continue
        failures = resp.get("failures", [])
        if failures:
            last_err = failures[0]
            if time.monotonic() >= deadline:
                break
            time.sleep(interval_s)
            continue
        task_arn = resp["tasks"][0]["taskArn"]
        ctx.on_cleanup(lambda t=task_arn: ecs.stop_task(cluster=cluster_arn, task=t, reason="test cleanup"))
        return task_arn
    raise AssertionError(f"run_task failed repeatedly: {last_err}")


def _wait_task(ctx, cluster_arn: str, task_arn: str, target_statuses: set[str], timeout_s: float = 180, interval_s: float = 5) -> dict[str, Any]:
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        resp = ecs.describe_tasks(cluster=cluster_arn, tasks=[task_arn])
        tasks = resp.get("tasks", [])
        if tasks:
            last = tasks[0]
            if last["lastStatus"] in target_statuses:
                return last
        time.sleep(interval_s)
    raise AssertionError(f"task never reached {target_statuses}; last={last}")


def _run_task_until_running(
    ctx, cluster_arn: str, task_def_arn: str, subnet_id: str, sg_id: str
) -> tuple[str, dict[str, Any]]:
    """A freshly-created execution role can be accepted by RunTask before it has propagated
    through STS, so the first task can stop immediately with a role/pull error. There is no
    independent "role is ready" signal to poll instead, so retry the whole run+wait cycle,
    bounded by a deadline, rather than sleeping blindly before the first attempt."""
    deadline = time.monotonic() + 120
    task_arn: str | None = None
    task: dict[str, Any] | None = None
    while True:
        task_arn = _run_task(ctx, cluster_arn, task_def_arn, subnet_id, sg_id)
        task = _wait_task(ctx, cluster_arn, task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
        if task["lastStatus"] == "RUNNING" or time.monotonic() >= deadline:
            return task_arn, task
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
