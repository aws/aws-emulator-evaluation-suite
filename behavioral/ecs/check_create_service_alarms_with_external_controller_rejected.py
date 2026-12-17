"""create-service-alarms-with-external-controller-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-alarms-with-external-controller-rejected"
GROUP = "deployment-configuration"
SERVICES = ["ecs"]

# Never run: every service here keeps a desired count of 0.
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless AWS answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _retire_service(ctx, ecs, cluster: str, name: str) -> None:
    """Force-delete the service and read DescribeServices until it is INACTIVE or missing."""
    _teardown(lambda: ecs.delete_service(cluster=cluster, service=name, force=True), "ServiceNotFoundException")()
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        found = ecs.describe_services(cluster=cluster, services=[name])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service {name!r} still {found[0]['status']!r} after DeleteService")
        time.sleep(2)


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses deploymentConfiguration.alarms on a service whose deployment controller
    is EXTERNAL and creates nothing; under the ECS controller the same alarms are stored as sent."""
    ecs = ctx.client("ecs")
    tagged = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-ecsalarm-")
    ecs.create_cluster(clusterName=cluster, tags=tagged)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecsalarm-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "memory": 64, "essential": True}],
        tags=tagged,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, td_arn))

    alarms = {"alarmNames": [ctx.unique_name("sim2real-ecsalarm-watch-")], "enable": True, "rollback": True}

    external = ctx.unique_name("sim2real-ecsalarm-ext-")
    ctx.on_cleanup(lambda: _retire_service(ctx, ecs, cluster, external))
    refused = _refusal(
        lambda: ecs.create_service(
            cluster=cluster,
            serviceName=external,
            desiredCount=0,
            deploymentController={"type": "EXTERNAL"},
            deploymentConfiguration={"alarms": alarms},
            tags=tagged,
        )
    )
    assert refused == (
        "InvalidParameterException",
        "Alarm based rollback feature is only supported with ECS deployment controller. "
        "Update to ECS deployment controller and try again.",
    ), (
        f"alarms under an EXTERNAL controller were refused with {refused!r}"
    )
    found = ecs.describe_services(cluster=cluster, services=[external])
    seen = [(s["serviceName"], s["status"]) for s in found["services"]]
    misses = [f.get("reason") for f in found["failures"]]
    assert (seen, misses) == ([], ["MISSING"]), (
        f"after the refusal DescribeServices returned services {seen!r} and failures {misses!r}"
    )

    rolling = ctx.unique_name("sim2real-ecsalarm-ecs-")
    created = ecs.create_service(
        cluster=cluster,
        serviceName=rolling,
        taskDefinition=td_arn,
        launchType="EC2",
        desiredCount=0,
        deploymentController={"type": "ECS"},
        deploymentConfiguration={"alarms": alarms},
        tags=tagged,
    )["service"]
    ctx.on_cleanup(lambda: _retire_service(ctx, ecs, cluster, rolling))
    assert created["serviceName"] == rolling, f"CreateService answered for {created['serviceName']!r}"

    described = ecs.describe_services(cluster=cluster, services=[rolling])["services"]
    assert len(described) == 1, f"DescribeServices returned {len(described)} services for one name"
    stored = described[0]["deploymentConfiguration"].get("alarms")
    assert stored == alarms, f"the ECS-controller service stores alarms {stored!r}, sent {alarms!r}"
    assert described[0]["deploymentController"] == {"type": "ECS"}, (
        f"the service reads deploymentController {described[0]['deploymentController']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
