"""update-service-desired-count-only-keeps-the-primary-deployment."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-desired-count-only-keeps-the-primary-deployment"
GROUP = "service-update"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAGS = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_until_gone(undo, *gone: str, retry: tuple, timeout_s: float = 300.0):
    """``undo()`` retried while it raises a code in ``retry``, to a deadline; ``gone`` is success."""

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code not in retry or time.monotonic() >= deadline:
                    raise
            time.sleep(5)

    return run_undo


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float = 3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last value: {last!r}")
        time.sleep(interval_s)


def _one_deployment(ecs, cluster: str, name: str) -> dict:
    deps = ecs.describe_services(cluster=cluster, services=[name])["services"][0]["deployments"]
    assert len(deps) == 1, f"expected exactly one deployment on {name!r}; got {deps!r}"
    return deps[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateService with only desiredCount changed rescales the existing PRIMARY deployment;
    no new deployment is created, and it reaches rolloutState COMPLETED at steady state.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()
    subnet_id = net.subnet_ids[0]
    sg_id = net.security_group_id

    cluster = ctx.unique_name("sim2real-behav-ecs-escc-")
    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(_retry_until_gone(
        lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException",
        retry=("ClusterContainsTasksException", "ClusterContainsServicesException")))

    family = ctx.unique_name("sim2real-behav-ecs-escc-td-")
    td_arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512", tags=_TAGS,
        containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "3600"]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        ecs.delete_task_definitions(taskDefinitions=[td_arn])

    ctx.on_cleanup(_drop_td)

    name = ctx.unique_name("sim2real-behav-ecs-escc-svc-")
    net_cfg = {"awsvpcConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id],
                                       "assignPublicIp": "ENABLED"}}
    ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=0,
                        launchType="FARGATE", networkConfiguration=net_cfg, tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
                             "ServiceNotFoundException", "ClusterNotFoundException"))

    initial = _poll_until(
        lambda: _one_deployment(ecs, cluster, name),
        lambda d: d["rolloutState"] == "COMPLETED",
        timeout_s=120.0,
    )
    assert initial["status"] == "PRIMARY", f"a new service's one deployment must be PRIMARY; got {initial!r}"
    original_id = initial["id"]

    resp = ecs.update_service(cluster=cluster, service=name, desiredCount=1)["service"]
    resp_deps = resp["deployments"]
    assert len(resp_deps) == 1, (
        f"a desiredCount-only UpdateService must return exactly one deployment; got {resp_deps!r}")
    assert (resp_deps[0]["id"], resp_deps[0]["status"]) == (original_id, "PRIMARY"), (
        f"the response's one deployment must be the original {original_id!r} still PRIMARY; "
        f"got {(resp_deps[0]['id'], resp_deps[0]['status'])!r}")

    steady = _poll_until(
        lambda: _one_deployment(ecs, cluster, name),
        lambda d: (d["desiredCount"], d["runningCount"], d["rolloutState"]) == (1, 1, "COMPLETED"),
        timeout_s=300.0,
    )
    assert (steady["id"], steady["status"], steady["rolloutState"]) == (
        original_id, "PRIMARY", "COMPLETED"
    ), (
        f"at steady state after the desiredCount-only update, the one deployment must still be "
        f"{original_id!r}, PRIMARY, COMPLETED; got "
        f"{(steady['id'], steady['status'], steady['rolloutState'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
