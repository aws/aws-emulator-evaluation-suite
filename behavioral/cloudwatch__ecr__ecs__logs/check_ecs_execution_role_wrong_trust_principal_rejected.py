"""ecs-execution-role-wrong-trust-principal-rejected."""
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

CHECK = "ecs-execution-role-wrong-trust-principal-rejected"
GROUP = "iam-trust"
SERVICES = ["cloudwatch", "ecr", "ecs", "logs"]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR, ECS and CloudWatch Logs call goes to the target.
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role whose trust policy grants ec2.amazonaws.com (not ecs-tasks.amazonaws.com)
    cannot be assumed by ECS: a Fargate task using it as executionRoleArn never reaches
    RUNNING and stops, while an identical task using a correctly-trusted role succeeds."""
    subnet_id, sg_id = _fargate_network(ctx)
    image = _push_test_image(ctx, ctx.unique_name("sim2real-ecrimg-"), tag="v1")
    cluster_arn = _create_cluster(ctx, ctx.unique_name("sim2real-cluster-"))

    # Positive control: role trusts ecs-tasks.amazonaws.com -> task runs.
    good_role_arn = _create_execution_role(
        ctx, ctx.unique_name("sim2real-goodrole-"), trusted_principal="ecs-tasks.amazonaws.com", allow_ecr=True
    )
    # Broken: role trusts ec2.amazonaws.com only -> ECS cannot assume it.
    bad_role_arn = _create_execution_role(
        ctx, ctx.unique_name("sim2real-badrole-"), trusted_principal="ec2.amazonaws.com", allow_ecr=True
    )

    good_taskdef = _register_task_def(
        ctx, ctx.unique_name("sim2real-taskdef-good-"), image["uri"], good_role_arn, command=["sh", "-c", "sleep 60"]
    )
    bad_family = ctx.unique_name("sim2real-taskdef-bad-")
    bad_taskdef = _register_task_def(
        ctx, bad_family, image["uri"], bad_role_arn, command=["sh", "-c", "sleep 60"]
    )

    good_task_arn, good_err = _launch_task(ctx, cluster_arn, good_taskdef, subnet_id, sg_id)
    assert good_err is None, f"control run_task with a correctly-trusted role was rejected: {good_err}"
    good_task = _wait_task(ctx, cluster_arn, good_task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
    assert good_task["lastStatus"] == "RUNNING", f"control task did not reach RUNNING: {good_task.get('stoppedReason')}"

    bad_task_arn, bad_err = _launch_task(ctx, cluster_arn, bad_taskdef, subnet_id, sg_id)
    if bad_err is not None:
        # ECS validates the trust relationship at RunTask time and rejects before
        # ever provisioning a task -- this is the expected rejection path.
        # _launch_task only returns an error here once that rejection has
        # persisted across its whole retry window.
        got_code = bad_err.response["Error"]["Code"]
        assert got_code == "ClientException", f"expected ClientException, got {got_code!r}: {bad_err}"
        expected_message = (
            f"ECS was unable to assume the role '{bad_role_arn}' that was provided for this "
            "task. Please verify that the role being passed has the proper trust relationship "
            "and permissions and that your IAM user has permissions to pass this role."
        )
        got_message = bad_err.response["Error"]["Message"]
        assert got_message == expected_message, f"expected {expected_message!r}, got {got_message!r}"
        # Independent read: RunTask never created a task row for this family, so
        # the container was never provisioned, not merely stopped afterward.
        ecs = ctx.client("ecs")
        live = ecs.list_tasks(cluster=cluster_arn, family=bad_family)["taskArns"]
        assert live == [], f"a task using the wrong-trust role was provisioned despite the rejection: {live}"
        return

    # If ECS did not reject synchronously, the task must still fail to reach RUNNING.
    bad_task = _wait_task(ctx, cluster_arn, bad_task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
    assert bad_task["lastStatus"] == "STOPPED", (
        f"task using a role with the wrong trust principal unexpectedly reached "
        f"{bad_task['lastStatus']!r}; it should never be assumable by ECS"
    )
    assert bad_task.get("stoppedReason"), "stopped task should carry a non-empty stoppedReason"


# ===== helpers =====

_NET_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _fargate_network(ctx) -> tuple[str, str]:
    """Return (subnet_id, sg_id) for launching Fargate (awsvpc) tasks.

    On real AWS the account's default VPC carries a dangling DHCP option set
    (DhcpOptionsId "default" -> InvalidDhcpOptionID.NotFound), which makes EVERY
    Fargate task fail at launch with stopCode ``TaskFailedToStart``. So a
    dedicated VPC is provisioned instead -- a freshly created VPC auto-associates
    a VALID DHCP option set -- with a public subnet + internet gateway + default
    route so the task can pull its image. Torn down by one registered cleanup
    that waits out the Fargate ENI-detachment lag before deleting the subnet.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.198.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _NET_TAGS}],
    )["Vpc"]["VpcId"]
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    az = ec2.describe_availability_zones()["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.198.0.0/25",
        AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _NET_TAGS}],
    )["Subnet"]["SubnetId"]
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _NET_TAGS}]
    )["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    rt_id = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    sg_id = next(
        sg["GroupId"]
        for sg in ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
        if sg["GroupName"] == "default"
    )

    def _teardown_network():
        deadline = time.monotonic() + 540
        # Fargate ENIs linger for a bit after tasks stop; wait them out (the
        # task cleanups registered LATER run FIRST under LIFO and have already
        # initiated the stop) so the subnet is deletable.
        while time.monotonic() < deadline:
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
            ).get("NetworkInterfaces", [])
            if not enis:
                break
            time.sleep(2)

        def retrying(fn, **kwargs):
            # Gone is done; DependencyViolation is retried while ENIs release; anything else raises.
            while True:
                try:
                    fn(**kwargs)
                    return
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                        return
                    if code != "DependencyViolation" or time.monotonic() >= deadline:
                        raise
                time.sleep(2)

        retrying(ec2.delete_subnet, SubnetId=subnet_id)
        retrying(ec2.detach_internet_gateway, InternetGatewayId=igw_id, VpcId=vpc_id)
        retrying(ec2.delete_internet_gateway, InternetGatewayId=igw_id)
        retrying(ec2.delete_vpc, VpcId=vpc_id)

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
    ecr.create_repository(
        repositoryName=repo_name,
        imageTagMutability="MUTABLE",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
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


def _create_execution_role(ctx, name: str, trusted_principal: str, allow_ecr: bool = True) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": trusted_principal}, "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))

    if allow_ecr:
        statements = [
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
        ]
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


def _create_cluster(ctx, name: str) -> str:
    ecs = ctx.client("ecs")
    cluster = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return cluster["clusterArn"]


def _register_task_def(ctx, family: str, image_uri: str, exec_role_arn: str, command: list[str]) -> str:
    ecs = ctx.client("ecs")
    container: dict[str, Any] = {"name": "app", "image": image_uri, "essential": True, "command": command}
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=exec_role_arn,
        containerDefinitions=[container],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, resp["taskDefinitionArn"]))
    return resp["taskDefinitionArn"]


def _launch_task(
    ctx, cluster_arn: str, task_def_arn: str, subnet_id: str, sg_id: str, *, timeout_s: float = 90, interval_s: float = 5
) -> tuple[str | None, ClientError | None]:
    """Run a task, retrying for the whole window on any failure -- confirmed by
    replay against real AWS: a freshly created IAM role is not immediately
    visible to ECS's own AssumeRole call, so even a role with a CORRECT trust
    policy can have its first several RunTask attempts rejected with the exact
    same "unable to assume the role" message a wrong trust principal produces.
    Only once the window elapses do we classify the last error: a role that
    will never become assumable keeps producing that message for the full
    window, while a role that was merely still propagating stops producing it
    partway through and this function returns its task instead. Returns
    (task_arn, None) on success, (None, exc) once the window elapses with a
    persisting trust-principal rejection, and raises for anything else."""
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
            failures = resp.get("failures", [])
            if not failures:
                task_arn = resp["tasks"][0]["taskArn"]
                ctx.on_cleanup(lambda t=task_arn: ecs.stop_task(cluster=cluster_arn, task=t, reason="test cleanup"))
                return task_arn, None
            last_err = AssertionError(f"RunTask reported failures: {failures}")
        except ClientError as exc:
            last_err = exc
        if time.monotonic() >= deadline:
            break
        time.sleep(interval_s)

    msg = str(last_err)
    if isinstance(last_err, ClientError) and ("unable to assume the role" in msg or "AccessDenied" in msg):
        return None, last_err
    raise AssertionError(f"run_task never succeeded before the deadline: {last_err}")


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


def _retire_task_definition(ecs, task_definition: str) -> None:
    """Deregister a task definition revision, then delete it: a deregistered revision stays
    INACTIVE until DeleteTaskDefinitions removes it. An already-deleted revision is fine; any
    other failure raises."""
    from botocore.exceptions import ClientError

    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    arn = described["taskDefinitionArn"]
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} teardown failed: {failures}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

