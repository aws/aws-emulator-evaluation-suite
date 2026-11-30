"""escc-daemon-service-reads-back-daemon-deployment-defaults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-daemon-service-reads-back-daemon-deployment-defaults"
GROUP = "service-config-defaults"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DAEMON service created without a deploymentConfiguration reads back 100/0, not the
    REPLICA defaults of 200/100, and ListServices' schedulingStrategy filter splits the two.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentConfiguration.html
    """
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-scn-escc-")
    cluster = _cluster(ctx, tok)
    td = _bridge_td(ctx, tok)["taskDefinitionArn"]
    replica = _service(ctx, cluster, f"{tok}-replica", taskDefinition=td, desiredCount=0,
                       launchType="EC2")
    daemon = _service(ctx, cluster, f"{tok}-daemon", taskDefinition=td, launchType="EC2",
                      schedulingStrategy="DAEMON")

    want = {f"{tok}-replica": ("REPLICA", 0, 200, 100), f"{tok}-daemon": ("DAEMON", 0, 100, 0)}
    for name, expected in want.items():
        s = _describe(ctx, cluster, name)
        dc = s["deploymentConfiguration"]
        got = (s["schedulingStrategy"], s["desiredCount"], dc["maximumPercent"],
               dc["minimumHealthyPercent"])
        assert got == expected, (
            f"{name}: (strategy, desired, max%, min%) expected {expected!r}, got {got!r}")

    for strategy, svc in (("DAEMON", daemon), ("REPLICA", replica)):
        listed = ecs.list_services(cluster=cluster, schedulingStrategy=strategy)["serviceArns"]
        assert listed == [svc["serviceArn"]], (
            f"schedulingStrategy={strategy} must list only its service; got {listed!r}")


#: A public image that needs no registry auth; desiredCount stays 0, so it is never pulled.
_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
_TAGS = [{"key": "sim2real:managed", "value": "true"}, {"key": "sim2real:check", "value": CHECK}]
#: A deleted service drains to INACTIVE before its cluster can be deleted.
_DRAIN_DEADLINE_S = 300.0
_GONE = ("ClusterNotFoundException", "ServiceNotFoundException", "ServiceNotActiveException")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds and return it; raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _teardown(fn, what: str, *, retry: tuple = (), timeout_s: float = _DRAIN_DEADLINE_S) -> None:
    """Run a delete; a gone resource is success, a `retry` code is retried to the deadline and
    any other failure raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code not in retry or time.monotonic() >= deadline:
                raise RuntimeError(f"teardown of {what} failed: {code}: {exc}") from exc
        time.sleep(5)


def _cluster(ctx, name: str) -> str:
    """A tagged cluster, deleted once its services have drained; returns its ARN."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=_TAGS)["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}",
                                     retry=("ClusterContainsServicesException",)))
    return arn


def _bridge_td(ctx, family: str) -> dict:
    """One EC2 bridge-mode revision of `family`; deregistered (if still ACTIVE) and deleted."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge", tags=_TAGS,
        containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True, "memory": 64,
                               "command": ["sleep", "3600"]}])["taskDefinition"]
    _drop_td(ctx, td["taskDefinitionArn"])
    return td


def _drop_td(ctx, arn: str) -> None:
    """Register the deregister-and-delete of one task definition revision."""
    ecs = ctx.client("ecs")

    def _drop() -> None:
        status = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
        if status == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if status != "DELETE_IN_PROGRESS":
            ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(lambda: _teardown(_drop, f"task definition {arn}"))


def _service(ctx, cluster: str, name: str, **kw) -> dict:
    """create_service, tagged, with its force-delete registered immediately after."""
    ecs = ctx.client("ecs")
    svc = ecs.create_service(cluster=cluster, serviceName=name, tags=_TAGS, **kw)["service"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ecs.delete_service(cluster=cluster, service=name, force=True), f"service {name}"))
    return svc


def _describe(ctx, cluster: str, name: str) -> dict:
    """The one service `name` in `cluster`, hard-failing on anything else."""
    resp = ctx.client("ecs").describe_services(cluster=cluster, services=[name])
    found = resp["services"]
    assert len(found) == 1, (
        f"DescribeServices must return exactly {name!r}; got {[s.get('serviceName') for s in found]!r}"
        f" with failures {resp.get('failures')!r}")
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
