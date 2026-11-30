"""fargate-task-definition-pidmode-host-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-task-definition-pidmode-host-rejected"
GROUP = "validation"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:latest"
_TAGS = [{"key": "sim2real", "value": "ecs-fargate-pidmode"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTaskDefinition refuses a FARGATE, awsvpc task definition that declares pidMode=host
    with ClientException, minting no revision; the identical definition with pidMode left private
    registers as the family's sole revision, since only the host PID namespace is Fargate-incompatible.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecsfnm-")
    ctx.on_cleanup(lambda: _drop_family(ecs, family))

    code, message = _error(lambda: ecs.register_task_definition(
        family=family, cpu="1024", memory="2048", networkMode="awsvpc", pidMode="host",
        requiresCompatibilities=["FARGATE"], containerDefinitions=[_container()], tags=_TAGS))
    expected = ("ClientException", "Tasks using the Fargate launch type do not support pidMode "
                "'host'. The supported value for pidMode is 'task'.")
    assert (code, message) == expected, (
        f"FARGATE + pidMode=host: got {(code, message)!r}, expected {expected!r}")
    left = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert left == [], f"the refusal minted a revision: {left!r}"

    ok = ecs.register_task_definition(
        family=family, cpu="1024", memory="2048", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], containerDefinitions=[_container()],
        tags=_TAGS)["taskDefinition"]
    assert (ok["revision"], ok.get("pidMode")) == (1, None), (
        f"the private-pidMode control must register as revision 1 with no pidMode, got "
        f"{(ok['revision'], ok.get('pidMode'))!r}")
    fetched = ecs.describe_task_definition(taskDefinition=ok["taskDefinitionArn"])["taskDefinition"]
    assert (fetched["revision"], fetched.get("pidMode")) == (1, None), (
        f"an independent describe of the control disagrees with the register response: "
        f"{(fetched['revision'], fetched.get('pidMode'))!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _container() -> dict:
    return {"name": "app", "image": _IMAGE, "essential": True}


def _drop_family(ecs, family: str) -> None:
    """Deregister every ACTIVE revision of this family, then delete all revisions; a failed delete raises."""
    active = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE").get("taskDefinitionArns", [])
    for arn in active:
        ecs.deregister_task_definition(taskDefinition=arn)
    inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE").get("taskDefinitionArns", [])
    all_arns = active + inactive
    if all_arns:
        failures = ecs.delete_task_definitions(taskDefinitions=all_arns).get("failures", [])
        if failures:
            raise RuntimeError(f"task definition family {family} teardown failed: {failures}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
