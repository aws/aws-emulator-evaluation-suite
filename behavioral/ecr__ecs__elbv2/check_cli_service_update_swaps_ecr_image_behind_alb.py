"""cli-service-update-swaps-ecr-image-behind-alb."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-service-update-swaps-ecr-image-behind-alb"
GROUP = "cli-workflow"
SERVICES = ["ecr", "ecs", "elbv2"]


# The local docker daemon pulls the public web-server image from ECR Public itself; its
# blobs and every ECR, ECS, ELB and IAM call go to the target.
@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Updating the task def's ECR image tag and forcing a new deployment replaces the task with one
    running the new image in the same ALB target group, and the old task's ENI is deregistered."""
    from fidelity_tests_runner import require_tools

    require_tools("aws")

    region = ctx.region
    account_id = ctx.client("sts").get_caller_identity()["Account"]

    vpc_id, subnet_ids = _create_network(ctx)
    sg_id = _create_http_sg(ctx, vpc_id)
    repo_uri = _create_ecr_repo(ctx, account_id, region)
    _push_image(ctx, repo_uri, "v1", "nginx/nginx:1.27-alpine", region, account_id)
    role_arn = _create_execution_role(ctx, _ecs_trust_doc())

    family = ctx.unique_name("sim2real-ecsswap")
    task_def_v1 = _register_task_def(ctx, family, repo_uri + ":v1", role_arn)
    cluster_arn = _create_cluster(ctx)
    tg_arn, _lb_arn, _dns = _create_alb_stack(ctx, vpc_id, subnet_ids, sg_id)
    service_name = _create_service(
        ctx, cluster_arn, task_def_v1, tg_arn, subnet_ids, sg_id
    )

    healthy_v1 = _poll_target_healthy(ctx, tg_arn, timeout_s=240)
    assert healthy_v1, "baseline (v1) target never became healthy"
    ecs = ctx.client("ecs")
    old_task_arns = set(
        ecs.list_tasks(cluster=cluster_arn, serviceName=service_name)["taskArns"]
    )
    assert old_task_arns, (
        f"service {service_name} has no running tasks after reaching baseline health"
    )

    # Swap the image tag and force a new deployment.
    _push_image(ctx, repo_uri, "v2", "docker/library/httpd:2.4-alpine", region, account_id)
    task_def_v2 = _register_task_def(ctx, family, repo_uri + ":v2", role_arn)
    _run_aws(
        ctx,
        "ecs",
        "update-service",
        "--cluster",
        cluster_arn,
        "--service",
        service_name,
        "--task-definition",
        task_def_v2,
        "--force-new-deployment",
        "--region",
        region,
    )

    # Track the specific new task/IP directly rather than waiting for the ECS
    # deployment to reach a fully-stabilized COMPLETED steady state -- that extra
    # stabilization wait (minimumHealthyPercent bookkeeping + old-task teardown)
    # isn't needed to prove the image swap propagated to the ALB, and blows the
    # per-check time budget when stacked after the baseline health wait.
    new_task = _poll_new_task_running(
        ctx, cluster_arn, service_name, old_task_arns, task_def_v2, timeout_s=180
    )
    new_ip = _task_private_ip(new_task)
    assert new_ip, "new task has no privateIPv4Address attachment"

    healthy_ips_v1 = {d["Target"]["Id"] for d in healthy_v1}
    assert new_ip not in healthy_ips_v1, (
        f"new task's ENI IP {new_ip} collides with a pre-swap healthy target IP {healthy_ips_v1}"
    )

    new_target = _poll_target_state(ctx, tg_arn, new_ip, "healthy", timeout_s=180)
    assert new_target["TargetHealth"]["State"] == "healthy", (
        "new task's target never reported healthy"
    )

    # The old task's IP must no longer be reported healthy once the new one has
    # taken over (draining/deregistered/absent are all acceptable -- "healthy" is
    # not). ECS deregisters/stops the old task shortly after the new one passes
    # its health checks, but that isn't instantaneous -- poll for it.
    old_ip = next(iter(healthy_ips_v1))
    old_state = _poll_target_state_change(ctx, tg_arn, old_ip, "healthy", timeout_s=120)
    assert old_state != "healthy", (
        f"old task's IP {old_ip} is still reported healthy after the swap (state={old_state})"
    )


def _run_shell(ctx, command, *, env_extra=None, timeout_s=60.0, check=True, cwd=None):
    ctx.verify_account_safety()
    env = ctx.subprocess_env()
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        command,
        shell=isinstance(command, str),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        cwd=cwd,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={result.returncode}):\n  cmd: {command}\n"
            f"  stderr: {result.stderr[-500:]}"
        )
    return result


def _run_script(ctx, script: str, *, timeout_s=120.0, check=True, env_extra=None):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
        f.write("#!/bin/bash\nset -euo pipefail\n")
        f.write(script)
        script_path = f.name
    try:
        os.chmod(script_path, 0o755)
        return _run_shell(
            ctx,
            ["bash", script_path],
            timeout_s=timeout_s,
            check=check,
            env_extra=env_extra,
        )
    finally:
        os.unlink(script_path)


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(
        ctx, ["aws", "--output", "json", *args], timeout_s=timeout_s, check=check
    )
    if not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return proc.stdout.strip()


def _ecs_trust_doc():
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _tag_spec(ctx, resource_type: str, kind: str) -> dict:
    return {
        "ResourceType": resource_type,
        "Tags": [{"Key": "Name", "Value": ctx.unique_name(f"sim2real-{kind}-")}],
    }


def _create_network(ctx):
    """A VPC with an IGW and two public subnets in two AZs, owned and torn down by this check."""
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.99.0.0/16", TagSpecifications=[_tag_spec(ctx, "vpc", "vpc")]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ctx, ec2, "delete_vpc", VpcId=vpc_id))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[_tag_spec(ctx, "internet-gateway", "igw")]
    )["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _delete_net(ctx, ec2, "delete_internet_gateway", InternetGatewayId=igw_id))
    ctx.on_cleanup(
        lambda: _delete_net(
            ctx, ec2, "detach_internet_gateway", InternetGatewayId=igw_id, VpcId=vpc_id
        )
    )

    azs = [az["ZoneName"] for az in ec2.describe_availability_zones()["AvailabilityZones"][:2]]
    subnet_ids = []
    for i, az in enumerate(azs):
        sid = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.99.{i}.0/24",
            AvailabilityZone=az,
            TagSpecifications=[_tag_spec(ctx, "subnet", f"subnet{i}")],
        )["Subnet"]["SubnetId"]
        ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
        ctx.on_cleanup(lambda sid=sid: _delete_net(ctx, ec2, "delete_subnet", SubnetId=sid))
        subnet_ids.append(sid)

    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[_tag_spec(ctx, "route-table", "rt")]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_net(ctx, ec2, "delete_route_table", RouteTableId=rt_id))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    for sid in subnet_ids:
        assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(
            lambda assoc_id=assoc_id: ec2.disassociate_route_table(AssociationId=assoc_id)
        )
    return vpc_id, subnet_ids


# EC2 network teardown waits (bounded) for AWS-managed ENIs to leave before it deletes: a deleted
# load balancer or stopped Fargate task releases its ENIs asynchronously, so an immediate
# DeleteSubnet / DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. That code is retried
# inside one shared window that fits the suite's 900 s cleanup budget; a final failure raises.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(ctx, client, op, **ident):
    from botocore.exceptions import ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, time.monotonic() + _teardown_wait_s(ctx, _NET_TEARDOWN_S))
    deadline = held[1]
    flt = [
        {"Name": _NET_ENI_FILTER[k], "Values": [v]}
        for k, v in ident.items()
        if k in _NET_ENI_FILTER
    ]
    while _net_enis(client, flt) and time.monotonic() < deadline:
        time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation through the teardown window; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [
        f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}"
        for e in enis
    ]


def _create_http_sg(ctx, vpc_id):
    name = ctx.unique_name("sim2real-ecsswap-sg-")
    out = _run_aws(
        ctx,
        "ec2",
        "create-security-group",
        "--group-name",
        name,
        "--description",
        "sim2real ecs/alb behavioral check",
        "--vpc-id",
        vpc_id,
        "--region",
        ctx.region,
        "--tag-specifications",
        f"ResourceType=security-group,Tags=[{{Key=sim2real,Value={CHECK}}}]",
    )
    sg_id = out["GroupId"]

    def _cleanup():
        _delete_net(ctx, ctx.client("ec2"), "delete_security_group", GroupId=sg_id)

    ctx.on_cleanup(_cleanup)
    _run_aws(
        ctx,
        "ec2",
        "authorize-security-group-ingress",
        "--group-id",
        sg_id,
        "--protocol",
        "tcp",
        "--port",
        "80",
        "--source-group",
        sg_id,
        "--region",
        ctx.region,
    )
    return sg_id


def _create_ecr_repo(ctx, account_id, region):
    name = ctx.unique_name("sim2real-ecsswap-repo-")
    _run_aws(
        ctx,
        "ecr",
        "create-repository",
        "--repository-name",
        name,
        "--region",
        region,
        "--tags",
        f"Key=sim2real,Value={CHECK}",
    )
    ecr = ctx.client("ecr")
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: ecr.delete_repository(repositoryName=name, force=True),
            ("RepositoryNotFoundException",),
        )
    )
    # the URI the target publishes for the repository
    return ctx.client("ecr").describe_repositories(repositoryNames=[name])["repositories"][0]["repositoryUri"]


def _http_request(method, url, headers=None, data=None, timeout_s=60.0):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _ecr_blob_exists(registry, repo_name, digest, auth_header):
    status, _, _ = _http_request(
        "HEAD", f"{registry}/v2/{repo_name}/blobs/{digest}", headers=auth_header
    )
    return status == 200


def _ecr_upload_blob(ctx, registry, repo_name, data, digest, auth_header):
    if _ecr_blob_exists(registry, repo_name, digest, auth_header):
        return
    status, body, headers = _http_request(
        "POST", f"{registry}/v2/{repo_name}/blobs/uploads/", headers=auth_header
    )
    assert status == 202, (
        f"failed to start blob upload for {digest} ({status}): {body[:300]!r}"
    )
    upload_url = headers.get("Location") or headers.get("location")
    if upload_url.startswith("/"):
        upload_url = f"{registry}{upload_url}"
    else:
        upload_url = ctx.endpoint_url(upload_url)
    sep = "&" if "?" in upload_url else "?"
    put_headers = dict(auth_header)
    put_headers["Content-Type"] = "application/octet-stream"
    status, body, _ = _http_request(
        "PUT",
        f"{upload_url}{sep}digest={digest}",
        headers=put_headers,
        data=data,
        timeout_s=120.0,
    )
    assert status in (200, 201, 202), (
        f"failed to complete blob upload for {digest} ({status}): {body[:300]!r}"
    )


def _ecr_push_manifest(
    registry, repo_name, tag, manifest_bytes, media_type, auth_header
):
    headers = dict(auth_header)
    headers["Content-Type"] = media_type
    status, body, _ = _http_request(
        "PUT",
        f"{registry}/v2/{repo_name}/manifests/{tag}",
        headers=headers,
        data=manifest_bytes,
    )
    assert status in (200, 201, 202), (
        f"failed to push manifest ({status}): {body[:300]!r}"
    )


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


def _ecr_registry(ctx):
    """The target's registry base URL (GetAuthorizationToken's proxyEndpoint, on the target) and
    the Basic authorization header for it."""
    auth = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    registry = ctx.endpoint_url(auth["proxyEndpoint"].rstrip("/"))
    return registry, {"Authorization": f"Basic {auth['authorizationToken']}"}


def _push_image(ctx, repo_uri, tag, source_image, region, account_id):
    """Copies a public web-server image (an ECR Public repository:tag such as
    'nginx/nginx:1.27-alpine') to the private ECR repo over the registry HTTP API: the local docker
    daemon pulls and saves it, and its manifest, config and layer blobs go to the target's
    registry (GetAuthorizationToken's proxyEndpoint)."""
    manifest_bytes, blobs = _public_base_image(ctx, f"public.ecr.aws/{source_image}")
    manifest = json.loads(manifest_bytes)
    registry, auth_header = _ecr_registry(ctx)
    repo_name = repo_uri.split("/", 1)[1]
    for ref in [manifest["config"], *manifest["layers"]]:
        _ecr_upload_blob(ctx, registry, repo_name, blobs[ref["digest"]], ref["digest"], auth_header)
    _ecr_push_manifest(registry, repo_name, tag, manifest_bytes, manifest["mediaType"], auth_header)


def _create_execution_role(ctx, trust_doc):
    name = ctx.unique_name("sim2real-ecsswap-role-")
    _run_aws(
        ctx,
        "iam",
        "create-role",
        "--role-name",
        name,
        "--assume-role-policy-document",
        json.dumps(trust_doc),
        "--tags",
        f"Key=sim2real,Value={CHECK}",
    )
    policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"

    iam = ctx.client("iam")

    def _cleanup():
        _gone_ok(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn), ("NoSuchEntity",))
        _gone_ok(lambda: iam.delete_role(RoleName=name), ("NoSuchEntity",))

    ctx.on_cleanup(_cleanup)
    _run_aws(
        ctx,
        "iam",
        "attach-role-policy",
        "--role-name",
        name,
        "--policy-arn",
        policy_arn,
    )
    role = _run_aws(ctx, "iam", "get-role", "--role-name", name)
    return role["Role"]["Arn"]


def _register_task_def(
    ctx, family, image_uri, role_arn, container_name="app", container_port=80
):
    container_def = {
        "name": container_name,
        "image": image_uri,
        "portMappings": [{"containerPort": container_port, "protocol": "tcp"}],
        "essential": True,
    }
    out = _run_aws(
        ctx,
        "ecs",
        "register-task-definition",
        "--family",
        family,
        "--requires-compatibilities",
        "FARGATE",
        "--network-mode",
        "awsvpc",
        "--cpu",
        "256",
        "--memory",
        "512",
        "--execution-role-arn",
        role_arn,
        "--container-definitions",
        json.dumps([container_def]),
        "--tags",
        f"key=sim2real,value={CHECK}",
        "--region",
        ctx.region,
    )
    arn = out["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_def(ctx.client("ecs"), arn))
    return arn


def _teardown_wait_s(ctx, cap_s: float) -> float:
    """Seconds one teardown wait may take: ``cap_s``, less when the cleanup budget leaves less."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _gone_ok(delete, gone_codes):
    """One teardown delete. Already gone is the outcome reached; any other error raises as it is, so
    SimParity retries the in-use codes it knows and reports the rest."""
    from botocore.exceptions import ClientError

    try:
        delete()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in gone_codes:
            raise


def _delete_cluster(ctx, ecs, arn):
    """DeleteCluster, retried while the deleted service's tasks still hold it; raise if it never goes."""
    from botocore.exceptions import ClientError

    busy = ("ClusterContainsServicesException", "ClusterContainsTasksException", "UpdateInProgressException")
    deadline = time.monotonic() + _teardown_wait_s(ctx, 120.0)
    while True:
        try:
            ecs.delete_cluster(cluster=arn)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ClusterNotFoundException":
                return
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(5)


def _retire_task_def(ecs, arn: str) -> None:
    """Deregister, then delete, one task definition revision, so no INACTIVE revision lingers."""
    ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
    if failures:
        raise RuntimeError(f"DeleteTaskDefinitions refused {arn}: {failures!r}")


def _create_cluster(ctx):
    name = ctx.unique_name("sim2real-ecsswap-cluster-")
    out = _run_aws(
        ctx,
        "ecs",
        "create-cluster",
        "--cluster-name",
        name,
        "--region",
        ctx.region,
        "--tags",
        f"key=sim2real,value={CHECK}",
    )
    arn = out["cluster"]["clusterArn"]
    ecs = ctx.client("ecs")
    ctx.on_cleanup(lambda: _delete_cluster(ctx, ecs, arn))
    return arn


def _create_alb_stack(ctx, vpc_id, subnet_ids, sg_id, port=80):
    lb_name = ctx.unique_name("sim2real-ecsswap-")[:32].rstrip("-")
    out = _run_aws(
        ctx,
        "elbv2",
        "create-load-balancer",
        "--name",
        lb_name,
        "--subnets",
        *subnet_ids,
        "--security-groups",
        sg_id,
        "--scheme",
        "internet-facing",
        "--type",
        "application",
        "--region",
        ctx.region,
        "--tags",
        f"Key=sim2real,Value={CHECK}",
    )
    lb = out["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    dns_name = lb["DNSName"]

    tg_name = ctx.unique_name("sim2real-ecsswap-tg-")[:32].rstrip("-")
    out2 = _run_aws(
        ctx,
        "elbv2",
        "create-target-group",
        "--name",
        tg_name,
        "--protocol",
        "HTTP",
        "--port",
        str(port),
        "--vpc-id",
        vpc_id,
        "--target-type",
        "ip",
        "--health-check-interval-seconds",
        "10",
        "--health-check-timeout-seconds",
        "5",
        "--healthy-threshold-count",
        "2",
        "--unhealthy-threshold-count",
        "2",
        "--region",
        ctx.region,
        "--tags",
        f"Key=sim2real,Value={CHECK}",
    )
    tg_arn = out2["TargetGroups"][0]["TargetGroupArn"]
    # A draining target holds its task (and the service's teardown) for the deregistration delay,
    # 300 s by default; 5 s keeps a replaced or deleted task's drain short.
    _run_aws(
        ctx,
        "elbv2",
        "modify-target-group-attributes",
        "--target-group-arn",
        tg_arn,
        "--attributes",
        "Key=deregistration_delay.timeout_seconds,Value=5",
        "--region",
        ctx.region,
    )

    _run_aws(
        ctx,
        "elbv2",
        "create-listener",
        "--load-balancer-arn",
        lb_arn,
        "--protocol",
        "HTTP",
        "--port",
        str(port),
        "--default-actions",
        f"Type=forward,TargetGroupArn={tg_arn}",
        "--region",
        ctx.region,
    )

    elbv2 = ctx.client("elbv2")

    def _cleanup_tg():
        _gone_ok(lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn), ("TargetGroupNotFound",))

    def _cleanup_lb():
        # Wait until the load balancer is gone, so its ENIs and their public IPs leave the subnets.
        _gone_ok(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn), ("LoadBalancerNotFound",))
        attempts = max(1, int(_teardown_wait_s(ctx, 300.0) // 2))
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
        )

    # LIFO: the load balancer (and its listener) goes first, then the target group it referenced.
    # A load balancer still deleting holds the network, so a failure there keeps the network up.
    ctx.on_cleanup(_cleanup_tg)
    ctx.on_cleanup(_cleanup_lb, holds_earlier=True)
    return tg_arn, lb_arn, dns_name


# IAM and target-group attachment are eventually consistent: CreateService refuses with these until
# the just-created role is assumable and the listener is attached. Any other refusal is final.
_CREATE_SERVICE_PROPAGATION = (
    "Unable to assume role",
    "does not have an associated load balancer",
)


def _create_service(
    ctx,
    cluster_arn,
    task_def_arn,
    tg_arn,
    subnet_ids,
    sg_id,
    container_name="app",
    container_port=80,
    desired_count=1,
):
    name = ctx.unique_name("sim2real-ecsswap-svc-")
    network_config = json.dumps(
        {
            "awsvpcConfiguration": {
                "subnets": subnet_ids,
                "securityGroups": [sg_id],
                "assignPublicIp": "ENABLED",
            }
        }
    )
    lb_config = json.dumps(
        [
            {
                "targetGroupArn": tg_arn,
                "containerName": container_name,
                "containerPort": container_port,
            }
        ]
    )

    deadline = time.monotonic() + 60
    last_err = ""
    created = False
    while time.monotonic() < deadline:
        proc = _run_shell(
            ctx,
            [
                "aws",
                "--output",
                "json",
                "ecs",
                "create-service",
                "--cluster",
                cluster_arn,
                "--service-name",
                name,
                "--task-definition",
                task_def_arn,
                "--desired-count",
                str(desired_count),
                "--launch-type",
                "FARGATE",
                "--network-configuration",
                network_config,
                "--load-balancers",
                lb_config,
                "--tags",
                f"key=sim2real,value={CHECK}",
                "--region",
                ctx.region,
            ],
            check=False,
        )
        if proc.returncode == 0:
            created = True
            break
        last_err = proc.stderr[-500:]
        if not any(t in last_err for t in _CREATE_SERVICE_PROPAGATION):
            raise AssertionError(f"create-service failed: {last_err}")
        time.sleep(5)
    if not created:
        raise AssertionError(f"create-service never succeeded: {last_err}")

    ecs = ctx.client("ecs")

    def _cleanup():
        # Force-delete the service, then wait until it is INACTIVE and its tasks have stopped, so
        # their ENIs leave the security group and subnets before those are deleted. A draining task
        # waits out the target group's deregistration delay first (5 s, set at creation).
        _gone_ok(
            lambda: ecs.delete_service(cluster=cluster_arn, service=name, force=True),
            ("ServiceNotFoundException", "ServiceNotActiveException"),
        )
        # Not the services_inactive waiter: it fails on a service already gone (MISSING).
        deadline = time.monotonic() + _teardown_wait_s(ctx, 300.0)
        while True:
            out = ecs.describe_services(cluster=cluster_arn, services=[name])
            states = [svc.get("status") for svc in out.get("services", [])]
            if all(st == "INACTIVE" for st in states):  # no entry: MISSING, gone
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"service {name} still {states} after DeleteService")
            time.sleep(2)
        deadline = time.monotonic() + _teardown_wait_s(ctx, 300.0)
        while True:
            arns = [
                arn
                for status in ("RUNNING", "STOPPED")
                for arn in ecs.list_tasks(cluster=cluster_arn, serviceName=name, desiredStatus=status)["taskArns"]
            ]
            tasks = ecs.describe_tasks(cluster=cluster_arn, tasks=arns)["tasks"] if arns else []
            live = [t["taskArn"] for t in tasks if t.get("lastStatus") != "STOPPED"]
            if not live:
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"tasks of service {name} not stopped after DeleteService: {live}")
            time.sleep(5)

    # Not holds_earlier: a service that will not go must not keep the billable load balancer up;
    # the network deletes after it still raise while its tasks hold their ENIs.
    ctx.on_cleanup(_cleanup)
    return name


def _poll_target_healthy(ctx, tg_arn, timeout_s=300.0, interval_s=10.0):
    elbv2 = ctx.client("elbv2")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = elbv2.describe_target_health(TargetGroupArn=tg_arn)
        healthy = [
            d
            for d in resp["TargetHealthDescriptions"]
            if d["TargetHealth"]["State"] == "healthy"
        ]
        if healthy:
            return healthy
        time.sleep(interval_s)
    return []


def _poll_target_state_change(
    ctx, tg_arn, target_ip, away_from_state, timeout_s=180.0, interval_s=5.0
):
    """Polls until the target's reported state is no longer `away_from_state` (or
    the target disappears from the target group entirely), returning the last
    observed state ("absent" if it dropped out of the describe response)."""
    elbv2 = ctx.client("elbv2")
    deadline = time.monotonic() + timeout_s
    state = away_from_state
    while time.monotonic() < deadline:
        resp = elbv2.describe_target_health(TargetGroupArn=tg_arn)
        match = next(
            (
                d
                for d in resp["TargetHealthDescriptions"]
                if d["Target"]["Id"] == target_ip
            ),
            None,
        )
        state = match["TargetHealth"]["State"] if match else "absent"
        if state != away_from_state:
            return state
        time.sleep(interval_s)
    return state


def _poll_new_task_running(
    ctx,
    cluster_arn,
    service_name,
    old_task_arns,
    task_def_arn,
    timeout_s=180.0,
    interval_s=5.0,
):
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        task_arns = set(
            ecs.list_tasks(cluster=cluster_arn, serviceName=service_name)["taskArns"]
        )
        new_arns = task_arns - old_task_arns
        if new_arns:
            tasks = ecs.describe_tasks(cluster=cluster_arn, tasks=list(new_arns))[
                "tasks"
            ]
            for t in tasks:
                if (
                    t["taskDefinitionArn"] == task_def_arn
                    and t["lastStatus"] == "RUNNING"
                ):
                    return t
        time.sleep(interval_s)
    raise AssertionError(
        "no RUNNING task with the new task definition appeared after force-new-deployment"
    )


def _task_private_ip(task):
    for att in task.get("attachments", []):
        for det in att.get("details", []):
            if det["name"] == "privateIPv4Address":
                return det["value"]
    return None


def _poll_target_state(ctx, tg_arn, target_ip, state, timeout_s=180.0, interval_s=5.0):
    elbv2 = ctx.client("elbv2")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        resp = elbv2.describe_target_health(TargetGroupArn=tg_arn)
        for d in resp["TargetHealthDescriptions"]:
            if d["Target"]["Id"] == target_ip:
                last = d["TargetHealth"]["State"]
                if last == state:
                    return d
        time.sleep(interval_s)
    raise AssertionError(
        f"target {target_ip} never reached state={state!r} (last seen: {last!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
