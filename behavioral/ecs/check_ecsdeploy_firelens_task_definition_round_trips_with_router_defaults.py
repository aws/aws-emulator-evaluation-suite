"""ecsdeploy-firelens-task-definition-round-trips-with-router-defaults."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-firelens-task-definition-round-trips-with-router-defaults"
GROUP = "config-round-trip"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A two-container FireLens task definition round-trips its order, router config and option-less
    awsfirelens logging, with ECS injecting user "0" on the router, hostPort, and derived
    compatibilities and requiresAttributes."""
    ecs = ctx.client("ecs")
    uri = "registry.invalid/sim2real-ecsdeploy"
    td = _task_def(ctx, ecs, uri, _exec_role(ctx), _log_group(ctx))
    got = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])["taskDefinition"]

    assert [c["name"] for c in got["containerDefinitions"]] == ["log-router", "service"], (
        f"container order must survive; got {[c['name'] for c in got['containerDefinitions']]!r}")
    router, service = got["containerDefinitions"]
    assert (router["image"], service["image"]) == (f"{uri}:fluent-bit-latest", f"{uri}:1.0"), (
        f"images {router['image']!r} / {service['image']!r}")
    assert router["firelensConfiguration"] == {"type": "fluentbit"}, (
        f"router firelensConfiguration {router.get('firelensConfiguration')!r}")
    assert (router["essential"], router["memoryReservation"], router["cpu"]) == (False, 512, 256), (
        f"router essential/memoryReservation/cpu {router['essential']!r}/"
        f"{router.get('memoryReservation')!r}/{router['cpu']!r}")
    assert router.get("user") == "0", (
        f"ECS injects user '0' on a FireLens router container; got {router.get('user')!r}")
    assert "user" not in service, f"no user is injected on the service container; got {service.get('user')!r}"
    assert service["portMappings"] == [{"containerPort": 8443, "hostPort": 8443, "protocol": "tcp"}], (
        f"an awsvpc port mapping gains hostPort == containerPort; got {service['portMappings']!r}")
    assert service["logConfiguration"] == {"logDriver": "awsfirelens"}, (
        f"the option-less awsfirelens driver must stay option-less; got {service['logConfiguration']!r}")
    assert (service["essential"], service["memory"], service["cpu"]) == (True, 4096, 1792), (
        f"service essential/memory/cpu {service['essential']!r}/{service.get('memory')!r}/{service['cpu']!r}")
    assert "firelensConfiguration" not in service, "only the router carries a firelensConfiguration"

    top = {k: got.get(k) for k in ("cpu", "memory", "networkMode", "requiresCompatibilities",
                                   "ephemeralStorage", "status", "revision")}
    assert top == {"cpu": "2048", "memory": "4096", "networkMode": "awsvpc",
                   "requiresCompatibilities": ["FARGATE"], "ephemeralStorage": {"sizeInGiB": 40},
                   "status": "ACTIVE", "revision": 1}, f"task-level fields {top!r}"
    assert sorted(got["compatibilities"]) == ["EC2", "FARGATE"], (
        f"compatibilities are COMPUTED from the definition; got {got['compatibilities']!r}")
    attrs = {a["name"] for a in got.get("requiresAttributes") or []}
    assert {"ecs.capability.firelens.fluentbit", "com.amazonaws.ecs.capability.logging-driver.awsfirelens",
            "ecs.capability.execution-role-awslogs", "ecs.capability.task-eni"} <= attrs, (
        f"requiresAttributes must name the FireLens, awslogs and task-ENI capabilities; got {sorted(attrs)!r}")
    # The ECR-pull capability is DERIVED from the image registry: these images are not ECR URIs.
    assert "ecs.capability.execution-role-ecr-pull" not in attrs, (
        f"a non-ECR image must not require the ECR-pull capability; got {sorted(attrs)!r}")


def _teardown(fn, what: str, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises, so the
    runner records the failure in cleanup_detail.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(10.0)


def _exec_role(ctx) -> str:
    """The task execution role: trusted by ecs-tasks, with the managed execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecsdeploy-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    policy = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                                     f"detach {name}"))
    return arn


def _log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecsdeploy-")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: _teardown(lambda: logs.delete_log_group(logGroupName=name),
                                     f"log group {name}"))
    return name


def _containers(ctx, uri: str, log_group: str) -> list[dict]:
    """Two containers: a non-essential Fluent Bit router, then the service."""
    return [
        {"name": "log-router", "image": f"{uri}:fluent-bit-latest", "cpu": 256,
         "memoryReservation": 512, "essential": False,
         "firelensConfiguration": {"type": "fluentbit"},
         "logConfiguration": {"logDriver": "awslogs", "options": {
             "awslogs-group": log_group, "awslogs-region": ctx.region,
             "awslogs-stream-prefix": "log-router"}}},
        {"name": "service", "image": f"{uri}:1.0", "cpu": 1792, "memory": 4096,
         "essential": True, "portMappings": [{"containerPort": 8443, "protocol": "tcp"}],
         "logConfiguration": {"logDriver": "awsfirelens"}},
    ]


def _task_def(ctx, ecs, uri: str, exec_role: str, log_group: str) -> dict:
    """Register the Fargate task definition; deregister + delete on cleanup."""
    family = ctx.unique_name("sim2real-ecsdeploy-td-")
    td = ecs.register_task_definition(
        family=family, cpu="2048", memory="4096", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], executionRoleArn=exec_role,
        ephemeralStorage={"sizeInGiB": 40}, containerDefinitions=_containers(ctx, uri, log_group),
    )["taskDefinition"]
    _register_td_cleanup(ctx, ecs, td["taskDefinitionArn"])
    return td


def _register_td_cleanup(ctx, ecs, arn: str) -> None:
    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"deregister {arn}")
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"delete {arn}")
    ctx.on_cleanup(_drop)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
