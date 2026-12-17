"""create-workflow-rejects-max-concurrent-runs-below-one."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-rejects-max-concurrent-runs-below-one"
GROUP = "workflow"
SERVICES = ["glue"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo_unless_gone(undo, *gone_codes: str):
    """Teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow accepts a MaxConcurrentRuns of 1 but refuses 0, the value just below the
    floor, and creates no workflow under the refused name.
    """
    glue = ctx.client("glue")
    at_floor = ctx.unique_name("sim2real-wf-floor-")
    below_floor = ctx.unique_name("sim2real-wf-zero-")

    glue.create_workflow(Name=at_floor, MaxConcurrentRuns=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo_unless_gone(
        lambda: glue.delete_workflow(Name=at_floor), "EntityNotFoundException"
    ))
    stored = glue.get_workflow(Name=at_floor)["Workflow"]
    assert stored.get("MaxConcurrentRuns") == 1, (
        f"a workflow created with MaxConcurrentRuns 1 read back {stored.get('MaxConcurrentRuns')!r}"
    )

    try:
        got = _refusal(lambda: glue.create_workflow(
            Name=below_floor, MaxConcurrentRuns=0, Tags={"sim2real": CHECK}
        ))
    finally:
        ctx.on_cleanup(_undo_unless_gone(
            lambda: glue.delete_workflow(Name=below_floor), "EntityNotFoundException"
        ))
    assert got == (
        "InvalidInputException", "MaxConcurrentRuns should be greater than or equal to 1 if present."
    ), f"CreateWorkflow with MaxConcurrentRuns 0 answered {got!r}"

    absent = _refusal(lambda: glue.get_workflow(Name=below_floor))
    assert absent == ("EntityNotFoundException", "Entity not found"), (
        f"the refused workflow must not exist; GetWorkflow answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
