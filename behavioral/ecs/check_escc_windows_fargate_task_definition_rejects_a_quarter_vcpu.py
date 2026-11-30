"""escc-windows-fargate-task-definition-rejects-a-quarter-vcpu."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-windows-fargate-task-definition-rejects-a-quarter-vcpu"
GROUP = "rejection"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Windows Fargate task definition at 256 CPU / 512 MiB is rejected with ClientException and
    its exact message, leaving no revision; 1024 / 2048 registers and round-trips as declared.

    The size table differs per operating system: the Linux minimum is not a valid Windows size.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-scn-escc-bad-")
    code, msg = _error(lambda: ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256",
        memory="512", runtimePlatform={"operatingSystemFamily": "WINDOWS_SERVER_2019_FULL"},
        containerDefinitions=[{"name": "web", "image": _WINDOWS_IMAGE, "essential": True}]))
    assert code == "ClientException", (
        f"256 CPU / 512 MiB on Windows Fargate should be refused ClientException, got {code!r}")
    want = ("No Fargate configuration exists for given values: 256 CPU, 512 memory. "
            "See the Amazon ECS documentation for the valid values.")
    assert msg == want, f"256/512 Windows refusal message: expected {want!r}, got {msg!r}"
    left = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert left == [], f"the rejected registration must leave no revision; got {left!r}"
    arn = _taskdef(ctx, "windows")
    td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    assert (td.get("cpu"), td.get("memory"), td.get("runtimePlatform")) == (
        "1024", "2048", {"operatingSystemFamily": "WINDOWS_SERVER_2019_FULL"}), (
        f"the 1024/2048 control must register as declared; got "
        f"{(td.get('cpu'), td.get('memory'), td.get('runtimePlatform'))!r}"
    )


#: A Linux image that needs no registry auth; no check in this family starts a task with it except
#: the lifecycle, so the image is never actually pulled in the probe checks.
_LINUX_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
#: The image the Windows Fargate task definition runs.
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
    """The error code fn() raises. A SUCCESS is a fidelity failure: real AWS rejects the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
    """Register one task definition of a named shape and return its ARN.

    linux   — Fargate, awsvpc, 0.25 vCPU, no runtimePlatform (the default OS)
    windows — Fargate, awsvpc, 1 vCPU / 2 GB, WINDOWS_SERVER_2019_FULL, the IIS container
    ec2     — EC2, bridge networking, 64 MiB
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
