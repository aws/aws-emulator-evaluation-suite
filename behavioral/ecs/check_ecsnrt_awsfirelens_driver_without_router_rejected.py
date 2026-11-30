"""ecsnrt-awsfirelens-driver-without-router-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-awsfirelens-driver-without-router-rejected"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Dropping the FireLens router from a family's redeploy while keeping the awsfirelens driver is
    refused and leaves the family's already-accepted revision untouched; restoring the router
    registers the next revision."""
    ecs = ctx.client("ecs")
    fam = ctx.unique_name("sim2real-ecsnrt-nofl-")
    app = {"name": "app", "image": "example.invalid/service:dev_build_service_latest",
           "memoryReservation": 128, "essential": True, "logConfiguration": {"logDriver": "awsfirelens"}}
    router = {"name": "router", "image": "example.invalid/sidecar:dev_build_sidecar_latest",
              "memoryReservation": 128, "essential": True,
              "firelensConfiguration": {"type": "fluentbit"}}

    # Positive control: router + app registers and becomes the family's accepted revision 1.
    baseline = _register(ctx, family=fam, containerDefinitions=[router, app])
    assert baseline["revision"] == 1, f"the first accepted registration is revision {baseline['revision']!r}, expected 1"
    assert {c["name"] for c in baseline["containerDefinitions"]} == {"router", "app"}, (
        f"the accepted definition holds {[c['name'] for c in baseline['containerDefinitions']]!r}"
    )

    # A redeploy on the SAME family that drops the router is refused, exact message included.
    code, msg = _error(lambda: ecs.register_task_definition(family=fam, containerDefinitions=[app]))
    assert code == "ClientException", f"awsfirelens without a router returned {code!r}, expected ClientException"
    want = ("When awsfirelens log driver is specified in log configuration, a firelens configuration "
            "object must be configured in one of the containers.")
    assert msg == want, f"refusal message: expected {want!r}, got {msg!r}"

    # The refusal creates no revision, and the family's already-accepted one is undisturbed.
    arns = ecs.list_task_definitions(familyPrefix=fam)["taskDefinitionArns"]
    assert arns == [baseline["taskDefinitionArn"]], (
        f"the refused redeploy left {arns!r} beyond the baseline revision {baseline['taskDefinitionArn']!r}"
    )
    latest = ecs.describe_task_definition(taskDefinition=fam)["taskDefinition"]
    assert latest["revision"] == 1, f"the family's latest revision moved to {latest['revision']!r} despite the refusal"
    assert {c["name"] for c in latest["containerDefinitions"]} == {"router", "app"}, (
        f"the family's latest definition now holds {[c['name'] for c in latest['containerDefinitions']]!r}"
    )

    # Restoring the router on a new redeploy proceeds to the next revision.
    fixed = _register(ctx, family=fam, containerDefinitions=[router, app])
    assert fixed["revision"] == 2, f"re-adding the router registers revision {fixed['revision']!r}, expected 2"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises; a SUCCESS is itself the finding, so it
    fails loudly."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _cluster(ctx, prefix: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait until ECS reports the service INACTIVE (the cluster
    delete registered before it fails while a service is still DRAINING)."""
    ecs = ctx.client("ecs")
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
