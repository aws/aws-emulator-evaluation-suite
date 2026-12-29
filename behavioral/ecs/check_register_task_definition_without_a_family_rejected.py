"""register-task-definition-without-a-family-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-without-a-family-rejected"
GROUP = "task-definitions"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_BLANK = "Family can not be blank."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the register call was accepted, it should be refused: {result!r}")


def _body(container: str) -> dict:
    return {
        "containerDefinitions": [
            {"name": container, "image": _IMAGE, "essential": True, "memory": 64}
        ],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


def _revisions(ecs, family: str, want: set) -> list:
    """The family's listed revision ARNs once they equal ``want`` (a list may lag a write);
    a list that still differs after 30 s raises."""
    deadline = time.monotonic() + 30.0
    while True:
        arns = [
            arn
            for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
            for arn in page["taskDefinitionArns"]
        ]
        if set(arns) == want:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the family's list did not converge in 30 s: it lists revisions "
                f"{sorted(a.rsplit(':', 1)[-1] for a in arns)!r}, expected {len(want)} revision(s)"
            )
        time.sleep(1.0)


def _drop(ecs, arn: str):
    """Deregister then delete one revision; any refusal raises."""

    def undo() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
        if failures:
            raise AssertionError(f"deleting a revision failed: {failures!r}")

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTaskDefinition requires a family: an omitted or empty family is refused, and the
    identical body under a named family then registers revision 2 directly after revision 1.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    raw = ctx.client("ecs", config=Config(parameter_validation=False))
    family = ctx.unique_name("sim2real-behav-ecs-nofam-")
    container = "probe"

    first = ecs.register_task_definition(family=family, **_body(container))["taskDefinition"]
    ctx.on_cleanup(_drop(ecs, first["taskDefinitionArn"]))
    assert (first["family"], first["revision"], first["status"]) == (family, 1, "ACTIVE"), (
        f"the named-family control registered as {first.get('family')!r} revision "
        f"{first.get('revision')!r} status {first.get('status')!r}, expected revision 1 ACTIVE"
    )

    omitted = _refusal(lambda: raw.register_task_definition(**_body(container)))
    assert omitted == ("InvalidParameterException", _BLANK), (
        f"a request with no family returned {omitted!r}, expected InvalidParameterException {_BLANK!r}"
    )
    empty = _refusal(lambda: raw.register_task_definition(family="", **_body(container)))
    assert empty == ("InvalidParameterException", _BLANK), (
        f"a request with family '' returned {empty!r}, expected InvalidParameterException {_BLANK!r}"
    )

    second = ecs.register_task_definition(family=family, **_body(container))["taskDefinition"]
    ctx.on_cleanup(_drop(ecs, second["taskDefinitionArn"]))
    assert (second["family"], second["revision"]) == (family, 2), (
        f"the named family's next revision is {second.get('revision')!r}, expected 2"
    )

    want = {first["taskDefinitionArn"], second["taskDefinitionArn"]}
    arns = _revisions(ecs, family, want)
    assert set(arns) == want, (
        f"the family lists {len(arns)} revision(s) {sorted(a.rsplit(':', 1)[-1] for a in arns)!r}, "
        "expected exactly revisions 1 and 2"
    )
    described = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    assert described["revision"] == 2 and described["containerDefinitions"][0]["name"] == container, (
        f"the bare family resolves to revision {described.get('revision')!r}, expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
