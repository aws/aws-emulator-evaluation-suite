"""fargate-task-definition-vcpu-and-gb-strings-register-as-units."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-task-definition-vcpu-and-gb-strings-register-as-units"
GROUP = "validation"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Fargate cpu/memory given as "1 vCPU"/"2 GB" register as "1024"/"2048", and "1 vcpu"/"1 GB"
    is validated after conversion: refused as 1024 CPU / 1024 memory with no revision minted.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ebecs-")

    def _register(cpu: str, memory: str) -> dict:
        td = ecs.register_task_definition(
            family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu=cpu,
            memory=memory, tags=_TAGS,
            containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True}],
        )["taskDefinition"]
        _drop_td(ctx, td["taskDefinitionArn"])
        return td

    ok = _register("1 vCPU", "2 GB")
    assert (ok["cpu"], ok["memory"], ok["revision"]) == ("1024", "2048", 1), (
        f"1 vCPU / 2 GB must register as revision 1 with 1024/2048; got "
        f"{(ok['cpu'], ok['memory'], ok['revision'])!r}")
    read = ecs.describe_task_definition(taskDefinition=ok["taskDefinitionArn"])["taskDefinition"]
    assert (read["cpu"], read["memory"]) == ("1024", "2048"), (
        f"DescribeTaskDefinition must read back the converted units; got "
        f"{(read['cpu'], read['memory'])!r}")

    got = _error(lambda: _register("1 vcpu", "1 GB"))
    want = ("ClientException", "No Fargate configuration exists for given values: 1024 CPU, "
            "1024 memory. See the Amazon ECS documentation for the valid values.")
    assert got == want, f"1 vcpu / 1 GB: expected {want!r}, got {got!r}"
    listed = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert listed == [ok["taskDefinitionArn"]], f"the refusal must mint no revision; {listed!r}"


#: A public image that needs no registry auth; desiredCount stays 0, so it is never pulled.
_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
_TAGS = [{"key": "sim2real:managed", "value": "true"}, {"key": "sim2real:check", "value": CHECK}]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _teardown(fn, what: str, *, timeout_s: float = 60.0) -> None:
    """Run a delete; an already-gone task definition is success, anything else raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"teardown of {what} failed: {code}: {exc}") from exc
        time.sleep(5)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
