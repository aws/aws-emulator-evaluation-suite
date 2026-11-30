"""update-service-task-definition-change-starts-a-new-primary-deployment."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-task-definition-change-starts-a-new-primary-deployment"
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


def _deployments(ecs, cluster: str, name: str) -> list:
    return ecs.describe_services(cluster=cluster, services=[name])["services"][0]["deployments"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateService with a new taskDefinition starts a second deployment carrying the new
    revision as PRIMARY, retiring the original deployment to ACTIVE with its own id unchanged
    and its rolloutState frozen at COMPLETED; the new deployment then completes as PRIMARY.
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

    def _register(cmd: str) -> str:
        arn = ecs.register_task_definition(
            family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
            cpu="256", memory="512", tags=_TAGS,
            containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True,
                                   "command": ["sleep", cmd]}],
        )["taskDefinition"]["taskDefinitionArn"]

        def _drop() -> None:
            ecs.deregister_task_definition(taskDefinition=arn)
            ecs.delete_task_definitions(taskDefinitions=[arn])

        ctx.on_cleanup(_drop)
        return arn

    td1_arn = _register("3600")
    td2_arn = _register("3601")
    assert td2_arn != td1_arn, f"two register_task_definition calls returned the same ARN {td1_arn!r}"

    name = ctx.unique_name("sim2real-behav-ecs-escc-svc-")
    net_cfg = {"awsvpcConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id],
                                       "assignPublicIp": "ENABLED"}}
    ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td1_arn, desiredCount=0,
                        launchType="FARGATE", networkConfiguration=net_cfg, tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
                             "ServiceNotFoundException", "ClusterNotFoundException"))

    def _one() -> dict:
        deps = _deployments(ecs, cluster, name)
        assert len(deps) == 1, f"expected exactly one deployment before the update; got {deps!r}"
        return deps[0]

    initial = _poll_until(_one, lambda d: d["rolloutState"] == "COMPLETED", timeout_s=120.0)
    original_id = initial["id"]
    assert initial["taskDefinition"] == td1_arn, (
        f"the first deployment must carry the first revision; got {initial['taskDefinition']!r}")

    # The retired deployment (desiredCount 0) drains away, so the pair is read from the
    # UpdateService response rather than from a polled DescribeServices window.
    deps = ecs.update_service(cluster=cluster, service=name, taskDefinition=td2_arn)["service"]["deployments"]
    assert len(deps) == 2, f"expected the UpdateService response to list two deployments; got {deps!r}"
    by_status = {d["status"]: d for d in deps}
    assert sorted(by_status) == ["ACTIVE", "PRIMARY"], (
        f"a taskDefinition change must leave one PRIMARY and one ACTIVE deployment; got "
        f"{[(d['id'], d['status']) for d in deps]!r}")
    primary, active = by_status["PRIMARY"], by_status["ACTIVE"]
    assert primary["id"] != original_id, (
        f"the new PRIMARY deployment must carry a new id, not the original {original_id!r}")
    assert primary["taskDefinition"] == td2_arn, (
        f"the new PRIMARY deployment must carry the new revision; got {primary['taskDefinition']!r}")
    assert active["id"] == original_id, (
        f"the retired deployment must keep its original id {original_id!r}; got {active['id']!r}")
    assert active["taskDefinition"] == td1_arn, (
        f"the retired deployment must keep its original revision; got {active['taskDefinition']!r}")
    assert active["rolloutState"] == "COMPLETED", (
        f"the retired deployment's rolloutState must stay COMPLETED; got {active['rolloutState']!r}")

    def _primary() -> dict:
        primaries = [d for d in _deployments(ecs, cluster, name) if d["status"] == "PRIMARY"]
        assert len(primaries) == 1, f"expected exactly one PRIMARY deployment; got {primaries!r}"
        return primaries[0]

    settled = _poll_until(_primary, lambda d: d["rolloutState"] == "COMPLETED", timeout_s=180.0)
    assert (settled["id"], settled["taskDefinition"]) == (primary["id"], td2_arn), (
        f"DescribeServices must show the new deployment {primary['id']!r} on the new revision as "
        f"PRIMARY; got {(settled['id'], settled['taskDefinition'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
