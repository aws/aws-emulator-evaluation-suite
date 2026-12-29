"""cli-negative-service-without-role-trust-never-runs-task."""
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

CHECK = "cli-negative-service-without-role-trust-never-runs-task"
GROUP = "permission-boundary"
SERVICES = ["ecr", "ecs", "elbv2"]


# The local docker daemon pulls the public web-server image from ECR Public itself; its
# blobs and every ECR, ECS, ELB and IAM call go to the target.
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ECS service whose task execution role does not trust ecs-tasks.amazonaws.com keeps
    runningCount 0 and registers no ALB target, while the same topology with a trusted role
    reaches runningCount 1 and a healthy target."""
    require_tools("aws")

    region = ctx.region
    account_id = ctx.client("sts").get_caller_identity()["Account"]

    vpc_id, subnet_ids = _network_subnets(ctx)
    sg_id = _create_http_sg(ctx, vpc_id)
    repo_uri = _create_ecr_repo(ctx, account_id, region)
    _push_image(ctx, repo_uri, "v1", "nginx/nginx:alpine", region, account_id)
    cluster_arn = _create_cluster(ctx)
    tg_arn, _lb_arn, _dns = _create_alb_stack(ctx, vpc_id, subnet_ids, sg_id)

    family = ctx.unique_name("sim2real-ecsneg")

    # --- Negative: execution role trusts a DIFFERENT service, not ecs-tasks. ---
    bad_role_arn = _create_execution_role(ctx, _wrong_trust_doc(), "bad")
    bad_task_def = _register_task_def(ctx, family + "-bad", repo_uri + ":v1", bad_role_arn)
    bad_service = _create_service(ctx, cluster_arn, bad_task_def, tg_arn, subnet_ids, sg_id, name_suffix="bad")

    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    deadline = time.monotonic() + 90
    saw_sample = False
    while time.monotonic() < deadline:
        svc = ecs.describe_services(cluster=cluster_arn, services=[bad_service])["services"][0]
        health = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
        assert svc["runningCount"] == 0, (
            f"service with an execution role that does not trust ecs-tasks.amazonaws.com "
            f"reached runningCount={svc['runningCount']} (should never launch a task)"
        )
        assert health == [], (
            f"target group registered targets {health} for a service whose execution role "
            "cannot be assumed by ECS"
        )
        saw_sample = True
        time.sleep(2)
    assert saw_sample, "negative-window loop never took a sample -- the deadline check is broken"

    _run_aws(ctx, "ecs", "update-service", "--cluster", cluster_arn, "--service", bad_service, "--desired-count", "0", "--region", region, check=False)
    _run_aws(ctx, "ecs", "delete-service", "--cluster", cluster_arn, "--service", bad_service, "--force", "--region", region, check=False)

    # --- Positive control: identical topology, correctly-trusted role. ---
    good_role_arn = _create_execution_role(ctx, _ecs_trust_doc(), "good")
    good_task_def = _register_task_def(ctx, family + "-good", repo_uri + ":v1", good_role_arn)
    good_service = _create_service(ctx, cluster_arn, good_task_def, tg_arn, subnet_ids, sg_id, name_suffix="good")

    healthy = _poll_target_healthy(ctx, tg_arn, timeout_s=300)
    assert healthy, "positive control (properly-trusted execution role) never became healthy"

    # DescribeServices' runningCount can lag a few seconds behind an ALB health check that
    # has already gone healthy against the real container (control-plane read consistency,
    # observed directly: one real-AWS run read runningCount=0 immediately after a healthy
    # target, then 1 on the very next call) -- bound the read, do not trust a single sample.
    svc = _poll_running_count(ctx, ecs, cluster_arn, good_service, expected=1, timeout_s=30.0)
    assert svc["runningCount"] == 1, (
        f"positive control (properly-trusted execution role) expected runningCount=1, "
        f"got {svc['runningCount']}"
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
        return _run_shell(ctx, ["bash", script_path], timeout_s=timeout_s, check=check, env_extra=env_extra)
    finally:
        os.unlink(script_path)


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(ctx, ["aws", "--output", "json", *args], timeout_s=timeout_s, check=check)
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


def _wrong_trust_doc():
    # Trusts an unrelated AWS service principal instead of ecs-tasks.amazonaws.com,
    # so ECS's agent can never assume this role to pull the image / push logs.
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _network_subnets(ctx):
    """The run's shared network and two of its subnets in distinct zones, for the ALB and tasks."""
    network = ctx.network()
    return network.vpc_id, network.subnet_ids[:2]


def _retry_delete(delete, busy_codes, gone_codes, what, *, timeout_s=600.0, interval_s=10.0):
    """A teardown delete, retried while AWS reports a dependency; raise if it never completes."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise AssertionError(f"teardown of {what} failed: {exc}") from exc
        time.sleep(interval_s)


def _create_http_sg(ctx, vpc_id):
    name = ctx.unique_name("sim2real-ecsneg-sg-")
    out = _run_aws(
        ctx, "ec2", "create-security-group", "--group-name", name,
        "--description", "sim2real ecs/alb behavioral check", "--vpc-id", vpc_id, "--region", ctx.region,
        "--tag-specifications", f"ResourceType=security-group,Tags=[{{Key=sim2real-check,Value={CHECK}}}]",
    )
    sg_id = out["GroupId"]
    ec2 = ctx.client("ec2")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), f"security group {sg_id}",
    ))
    # Only the ALB (health checks) and the tasks inside the VPC reach port 80; the runner never
    # connects to it.
    _run_aws(
        ctx, "ec2", "authorize-security-group-ingress", "--group-id", sg_id,
        "--protocol", "tcp", "--port", "80", "--cidr", ctx.network().cidr, "--region", ctx.region,
    )
    return sg_id


def _create_ecr_repo(ctx, account_id, region):
    name = ctx.unique_name("sim2real-ecsneg-repo-")
    _run_aws(
        ctx, "ecr", "create-repository", "--repository-name", name, "--region", region,
        "--tags", f"Key=sim2real-check,Value={CHECK}",
    )
    ecr = ctx.client("ecr")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ecr.delete_repository(repositoryName=name, force=True),
        (), ("RepositoryNotFoundException",), f"ECR repository {name}",
    ))
    # the URI the target publishes for the repository
    return ctx.client("ecr").describe_repositories(repositoryNames=[name])["repositories"][0]["repositoryUri"]


def _http_request(method, url, headers=None, data=None, timeout_s=60.0):
    # Authorization goes on this request only: Docker Hub answers a blob GET with a redirect to a
    # pre-signed CDN URL, which rejects (400) a request that still carries the registry token.
    headers = dict(headers or {})
    auth = headers.pop("Authorization", None)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    if auth:
        req.add_unredirected_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _ecr_blob_exists(registry, repo_name, digest, auth_header):
    status, _, _ = _http_request("HEAD", f"{registry}/v2/{repo_name}/blobs/{digest}", headers=auth_header)
    return status == 200


def _ecr_upload_blob(ctx, registry, repo_name, data, digest, auth_header):
    if _ecr_blob_exists(registry, repo_name, digest, auth_header):
        return
    status, body, headers = _http_request("POST", f"{registry}/v2/{repo_name}/blobs/uploads/", headers=auth_header)
    assert status == 202, f"failed to start blob upload for {digest} ({status}): {body[:300]!r}"
    upload_url = headers.get("Location") or headers.get("location")
    if upload_url.startswith("/"):
        upload_url = f"{registry}{upload_url}"
    else:
        upload_url = ctx.endpoint_url(upload_url)
    sep = "&" if "?" in upload_url else "?"
    put_headers = dict(auth_header)
    put_headers["Content-Type"] = "application/octet-stream"
    status, body, _ = _http_request(
        "PUT", f"{upload_url}{sep}digest={digest}", headers=put_headers, data=data, timeout_s=120.0
    )
    assert status in (200, 201, 202), f"failed to complete blob upload for {digest} ({status}): {body[:300]!r}"


def _ecr_push_manifest(registry, repo_name, tag, manifest_bytes, media_type, auth_header):
    headers = dict(auth_header)
    headers["Content-Type"] = media_type
    status, body, _ = _http_request(
        "PUT", f"{registry}/v2/{repo_name}/manifests/{tag}", headers=headers, data=manifest_bytes
    )
    assert status in (200, 201, 202), f"failed to push manifest ({status}): {body[:300]!r}"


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


def _create_execution_role(ctx, trust_doc, tag):
    name = ctx.unique_name(f"sim2real-ecsneg-role-{tag}-")
    _run_aws(
        ctx, "iam", "create-role", "--role-name", name, "--assume-role-policy-document", json.dumps(trust_doc),
        "--tags", f"Key=sim2real-check,Value={CHECK}",
    )
    policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"

    iam = ctx.client("iam")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: iam.delete_role(RoleName=name), ("DeleteConflict",), ("NoSuchEntity",), f"IAM role {name}",
    ))
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn),
        (), ("NoSuchEntity",), f"policy attachment on {name}",
    ))
    _run_aws(ctx, "iam", "attach-role-policy", "--role-name", name, "--policy-arn", policy_arn)
    role = _run_aws(ctx, "iam", "get-role", "--role-name", name)
    return role["Role"]["Arn"]


def _register_task_def(ctx, family, image_uri, role_arn, container_name="app", container_port=80):
    container_def = {
        "name": container_name,
        "image": image_uri,
        "portMappings": [{"containerPort": container_port, "protocol": "tcp"}],
        "essential": True,
    }
    out = _run_aws(
        ctx, "ecs", "register-task-definition",
        "--family", family,
        "--requires-compatibilities", "FARGATE",
        "--network-mode", "awsvpc",
        "--cpu", "256", "--memory", "512",
        "--execution-role-arn", role_arn,
        "--container-definitions", json.dumps([container_def]),
        "--region", ctx.region,
        "--tags", f"key=sim2real-check,value={CHECK}",
    )
    arn = out["taskDefinition"]["taskDefinitionArn"]
    ecs = ctx.client("ecs")
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, arn))
    return arn


def _create_cluster(ctx):
    name = ctx.unique_name("sim2real-ecsneg-cluster-")
    out = _run_aws(
        ctx, "ecs", "create-cluster", "--cluster-name", name, "--region", ctx.region,
        "--tags", f"key=sim2real-check,value={CHECK}",
    )
    arn = out["cluster"]["clusterArn"]
    ecs = ctx.client("ecs")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ecs.delete_cluster(cluster=arn),
        ("ClusterContainsServicesException", "ClusterContainsTasksException", "UpdateInProgressException"),
        ("ClusterNotFoundException",), f"ECS cluster {arn}",
    ))
    return arn


def _create_alb_stack(ctx, vpc_id, subnet_ids, sg_id, port=80):
    lb_name = ctx.unique_name("sim2real-ecsneg-")[:32].rstrip("-")
    out = _run_aws(
        ctx, "elbv2", "create-load-balancer", "--name", lb_name,
        "--subnets", *subnet_ids, "--security-groups", sg_id,
        "--scheme", "internet-facing", "--type", "application", "--region", ctx.region,
        "--tags", f"Key=sim2real-check,Value={CHECK}",
    )
    lb = out["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    dns_name = lb["DNSName"]

    tg_name = ctx.unique_name("sim2real-ecsneg-tg-")[:32].rstrip("-")
    out2 = _run_aws(
        ctx, "elbv2", "create-target-group", "--name", tg_name,
        "--protocol", "HTTP", "--port", str(port), "--vpc-id", vpc_id, "--target-type", "ip",
        "--health-check-interval-seconds", "10", "--health-check-timeout-seconds", "5",
        "--healthy-threshold-count", "2", "--unhealthy-threshold-count", "2",
        "--region", ctx.region,
        "--tags", f"Key=sim2real-check,Value={CHECK}",
    )
    tg_arn = out2["TargetGroups"][0]["TargetGroupArn"]

    _run_aws(
        ctx, "elbv2", "create-listener", "--load-balancer-arn", lb_arn,
        "--protocol", "HTTP", "--port", str(port),
        "--default-actions", f"Type=forward,TargetGroupArn={tg_arn}", "--region", ctx.region,
    )

    elbv2 = ctx.client("elbv2")

    def _cleanup_lb():
        _retry_delete(
            lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn),
            ("ResourceInUse", "OperationNotPermitted"), ("LoadBalancerNotFound",), f"load balancer {lb_arn}",
        )
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    ctx.on_cleanup(lambda: _retry_delete(
        lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn),
        ("ResourceInUse",), ("TargetGroupNotFound",), f"target group {tg_arn}",
    ))
    ctx.on_cleanup(_cleanup_lb)
    return tg_arn, lb_arn, dns_name


def _create_service(ctx, cluster_arn, task_def_arn, tg_arn, subnet_ids, sg_id, container_name="app", container_port=80, desired_count=1, name_suffix=""):
    name = ctx.unique_name(f"sim2real-ecsneg-svc-{name_suffix}-")
    network_config = json.dumps(
        {"awsvpcConfiguration": {"subnets": subnet_ids, "securityGroups": [sg_id], "assignPublicIp": "ENABLED"}}
    )
    lb_config = json.dumps([{"targetGroupArn": tg_arn, "containerName": container_name, "containerPort": container_port}])

    deadline = time.monotonic() + 60
    last_exc = None
    created = False
    while time.monotonic() < deadline:
        try:
            _run_aws(
                ctx, "ecs", "create-service",
                "--cluster", cluster_arn, "--service-name", name,
                "--task-definition", task_def_arn,
                "--desired-count", str(desired_count),
                "--launch-type", "FARGATE",
                "--network-configuration", network_config,
                "--load-balancers", lb_config,
                "--region", ctx.region,
                "--tags", f"key=sim2real-check,value={CHECK}",
            )
            created = True
            break
        except AssertionError as exc:
            last_exc = exc
            time.sleep(5)
    if not created:
        raise AssertionError(f"create-service never succeeded: {last_exc}")

    ecs = ctx.client("ecs")

    def _cleanup():
        # Force-delete the service, then wait until it is INACTIVE and its tasks have stopped,
        # so their ENIs leave the security group and subnets before those are deleted.
        _retry_delete(
            lambda: ecs.delete_service(cluster=cluster_arn, service=name, force=True),
            (), ("ServiceNotFoundException", "ServiceNotActiveException"), f"ECS service {name}",
        )
        ecs.get_waiter("services_inactive").wait(
            cluster=cluster_arn, services=[name], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )
        deadline = time.monotonic() + 300.0
        while True:
            live = ecs.list_tasks(cluster=cluster_arn, serviceName=name, desiredStatus="RUNNING")["taskArns"]
            stopping = ecs.list_tasks(cluster=cluster_arn, serviceName=name, desiredStatus="STOPPED")["taskArns"]
            pending = [t for t in (ecs.describe_tasks(cluster=cluster_arn, tasks=stopping)["tasks"] if stopping else [])
                       if t.get("lastStatus") != "STOPPED"]
            if not live and not pending:
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"tasks of {name} still running 300s after DeleteService")
            time.sleep(10)

    ctx.on_cleanup(_cleanup)
    return name


def _poll_running_count(ctx, ecs, cluster_arn, service_name, expected, timeout_s=30.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    svc = ecs.describe_services(cluster=cluster_arn, services=[service_name])["services"][0]
    while svc["runningCount"] != expected and time.monotonic() < deadline:
        time.sleep(interval_s)
        svc = ecs.describe_services(cluster=cluster_arn, services=[service_name])["services"][0]
    return svc


def _poll_target_healthy(ctx, tg_arn, timeout_s=300.0, interval_s=10.0):
    elbv2 = ctx.client("elbv2")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = elbv2.describe_target_health(TargetGroupArn=tg_arn)
        healthy = [d for d in resp["TargetHealthDescriptions"] if d["TargetHealth"]["State"] == "healthy"]
        if healthy:
            return healthy
        time.sleep(interval_s)
    return []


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
