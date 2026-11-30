"""escc-ec2-service-keeps-desired-count-without-capacity."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-ec2-service-keeps-desired-count-without-capacity"
GROUP = "service-scheduler"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EC2 service of desiredCount 2 on a cluster without instances stays ACTIVE at 2 desired and 0
    running, and its events record that no container instance could take the task.
    """
    cluster = _cluster(ctx)
    td = _taskdef(ctx, "ec2")
    name = ctx.unique_name("sim2real-scn-escc-svc-")
    _service(ctx, cluster, name, taskDefinition=td, desiredCount=2, launchType="EC2")
    s = _describe(ctx, cluster, name)
    assert (s.get("status"), s.get("desiredCount"), s.get("runningCount")) == ("ACTIVE", 2, 0), (
        f"the service must be ACTIVE with desiredCount 2 and nothing running; got "
        f"{(s.get('status'), s.get('desiredCount'), s.get('runningCount'))!r}"
    )
    # The first placement attempt is asynchronous; the scheduler's verdict then stays in events.
    events = _poll(
        lambda: [e.get("message", "") for e in _describe(ctx, cluster, name).get("events") or []],
        lambda msgs: any("unable to place a task" in m for m in msgs),
        timeout_s=240.0, interval_s=10.0,
        description="the scheduler records that it could not place a task",
    )
    assert any("no container instance" in m for m in events), (
        f"the placement failure must name the missing container instances; events were {events!r}"
    )
    s = _describe(ctx, cluster, name)
    assert (s.get("desiredCount"), s.get("runningCount")) == (2, 0), (
        f"a failed placement must not lower desiredCount; got "
        f"{(s.get('desiredCount'), s.get('runningCount'))!r}"
    )


# ===== helpers =====
#: A Linux image that needs no registry auth.
_LINUX_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
#: The IIS image of the Windows Fargate task definition.
_WINDOWS_IMAGE = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"
_RETRY_DEADLINE_S = 300.0
#: Measured: DRAINING -> INACTIVE took about 50 s after DeleteService on a zero-task service.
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
    """The error code fn() raises; fails if the call succeeds."""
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
    """Register a task definition of a named shape and return its ARN: linux (Fargate awsvpc,
    0.25 vCPU), windows (Fargate awsvpc, 1 vCPU / 2 GB, WINDOWS_SERVER_2019_FULL, IIS)
    or ec2 (EC2 bridge, 64 MiB).
    """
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
