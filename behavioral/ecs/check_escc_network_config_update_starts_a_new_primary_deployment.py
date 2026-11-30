"""escc-network-config-update-starts-a-new-primary-deployment."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-network-config-update-starts-a-new-primary-deployment"
GROUP = "service-update"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Enabling the public IP via UpdateService starts a new PRIMARY deployment carrying ENABLED.
    The service-level value flips to ENABLED and the old deployment stays ACTIVE with DISABLED,
    because the network configuration belongs to the deployment."""
    sub = _subnet(ctx)
    cluster = _cluster(ctx)
    name = ctx.unique_name("sim2real-scn-escc-svc-")
    _service(ctx, cluster, name, taskDefinition=_taskdef(ctx, "linux"), desiredCount=0,
             launchType="FARGATE", networkConfiguration=_awsvpc(sub))
    first = [d["id"] for d in _describe(ctx, cluster, name).get("deployments") or []]
    assert len(first) == 1, f"a new service has one deployment; got {first!r}"
    ctx.client("ecs").update_service(cluster=cluster, service=name,
                                     networkConfiguration=_awsvpc(sub, "ENABLED"))
    s = _describe(ctx, cluster, name)
    svc_ip = s["networkConfiguration"]["awsvpcConfiguration"].get("assignPublicIp")
    assert svc_ip == "ENABLED", f"the service-level value must flip to ENABLED; got {svc_ip!r}"
    deps = {d["status"]: d for d in s.get("deployments") or []}
    assert sorted(deps) == ["ACTIVE", "PRIMARY"], (
        f"the update must leave one PRIMARY and the old deployment ACTIVE; got "
        f"{[(d.get('id'), d.get('status')) for d in s.get('deployments') or []]!r}"
    )
    assert deps["ACTIVE"]["id"] == first[0] and deps["PRIMARY"]["id"] != first[0], (
        f"the old deployment {first[0]!r} must be the ACTIVE one; got "
        f"PRIMARY={deps['PRIMARY']['id']!r} ACTIVE={deps['ACTIVE']['id']!r}"
    )
    ips = {st: d["networkConfiguration"]["awsvpcConfiguration"].get("assignPublicIp")
           for st, d in deps.items()}
    assert ips == {"PRIMARY": "ENABLED", "ACTIVE": "DISABLED"}, (
        f"each deployment must carry its own network configuration; got {ips!r}"
    )


#: A public Linux image that needs no registry auth.
_LINUX_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
#: A Windows Server 2019 IIS image for the Windows Fargate task definition.
_WINDOWS_IMAGE = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"
_RETRY_DEADLINE_S = 300.0
#: DRAINING -> INACTIVE takes about 50 s after DeleteService on a zero-task service.
_DRAIN_DEADLINE_S = 240.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _code(fn) -> str:
    """Return the error code fn() raises; fail if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _retry_dependency(fn, *, timeout_s=_RETRY_DEADLINE_S) -> None:
    """Retry ONE refusal — DependencyViolation while a Fargate ENI is still being released — with a
    bounded deadline. Any other error, or an already-gone resource, ends the loop."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(5)


def _subnet(ctx) -> str:
    """A private VPC and one subnet of our own, so no check depends on a default VPC existing."""
    ec2 = ctx.client("ec2")
    tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-escc-net-")}]
    vpc = ec2.create_vpc(
        CidrBlock="10.91.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          description=f"vpc {vpc} available")
    sub = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.91.1.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _cluster(ctx) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-scn-escc-cl-")
    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return name


def _taskdef(ctx, kind: str, **overrides) -> str:
    """Register a task definition of a named shape and return its ARN: linux (Fargate, 0.25 vCPU,
    no runtimePlatform), windows (Fargate, 1 vCPU / 2 GB, WINDOWS_SERVER_2019_FULL, IIS) or ec2
    (bridge networking, 64 MiB)."""
    ecs = ctx.client("ecs")
    family = ctx.unique_name(f"sim2real-scn-escc-{kind}-")
    if kind == "linux":
        kw = dict(networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256",
                  memory="512",
                  containerDefinitions=[{"name": "web", "image": _LINUX_IMAGE, "essential": True,
                                         "command": ["sleep", "3600"]}])
    elif kind == "windows":
        kw = dict(networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="1024",
                  memory="2048",
                  runtimePlatform={"operatingSystemFamily": "WINDOWS_SERVER_2019_FULL"},
                  containerDefinitions=[{"name": "web", "image": _WINDOWS_IMAGE, "essential": True,
                                         "memory": 1024, "cpu": 512,
                                         "portMappings": [{"containerPort": 80}]}])
    elif kind == "ec2":
        kw = dict(networkMode="bridge", requiresCompatibilities=["EC2"],
                  containerDefinitions=[{"name": "web", "image": _LINUX_IMAGE, "essential": True,
                                         "memory": 64, "command": ["sleep", "3600"]}])
    else:
        raise ValueError(kind)
    kw.update(overrides)
    arn = ecs.register_task_definition(family=family, **kw)["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


def _service(ctx, cluster: str, name: str, **kw) -> dict:
    """create_service with its force-delete registered immediately after."""
    ecs = ctx.client("ecs")
    svc = ecs.create_service(cluster=cluster, serviceName=name, **kw)["service"]
    ctx.on_cleanup(lambda: _force_delete(ctx, cluster, name))
    return svc


def _force_delete(ctx, cluster: str, name: str) -> None:
    try:
        ctx.client("ecs").delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException",
                                                 "ClusterNotFoundException"):
            raise


def _describe(ctx, cluster: str, name: str, **kw) -> dict:
    resp = ctx.client("ecs").describe_services(cluster=cluster, services=[name], **kw)
    found = resp.get("services") or []
    assert len(found) == 1, (
        f"DescribeServices must return exactly the one service {name!r}; it returned "
        f"{[s.get('serviceName') for s in found]!r} with failures {resp.get('failures')!r}"
    )
    return found[0]


def _absent(ctx, cluster: str, name: str) -> None:
    """The never-created service is reported as a MISSING failure, not as a service."""
    resp = ctx.client("ecs").describe_services(cluster=cluster, services=[name])
    assert resp.get("services") == [], (
        f"the rejected request must leave no service behind; DescribeServices returned "
        f"{resp.get('services')!r}"
    )
    reasons = [f.get("reason") for f in resp.get("failures") or []]
    assert reasons == ["MISSING"], f"expected one MISSING failure for {name!r}, got {reasons!r}"


def _awsvpc(subnet: str, public: str | None = None) -> dict:
    cfg: dict = {"subnets": [subnet]}
    if public is not None:
        cfg["assignPublicIp"] = public
    return {"awsvpcConfiguration": cfg}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
