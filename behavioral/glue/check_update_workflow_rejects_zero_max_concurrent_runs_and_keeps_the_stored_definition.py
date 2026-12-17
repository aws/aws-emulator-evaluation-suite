"""update-workflow-rejects-zero-max-concurrent-runs-and-keeps-the-stored-definition."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workflow-rejects-zero-max-concurrent-runs-and-keeps-the-stored-definition"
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


def _definition(glue, name: str) -> tuple:
    wf = glue.get_workflow(Name=name)["Workflow"]
    return wf.get("Description"), wf.get("DefaultRunProperties"), wf.get("MaxConcurrentRuns")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWorkflow refuses MaxConcurrentRuns 0 without touching the stored description, run
    properties or limit, and the same update with a limit of 1 then replaces all three.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-wf-update-")
    original = ("nightly ingest", {"stage": "raw", "owner": "ingest"}, 3)

    glue.create_workflow(
        Name=name,
        Description=original[0],
        DefaultRunProperties=original[1],
        MaxConcurrentRuns=original[2],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo_unless_gone(lambda: glue.delete_workflow(Name=name), "EntityNotFoundException"))
    assert _definition(glue, name) == original, (
        f"the created workflow read back as {_definition(glue, name)!r}, expected {original!r}"
    )

    revised = ("nightly ingest, curated", {"stage": "curated"})
    got = _refusal(lambda: glue.update_workflow(
        Name=name, Description=revised[0], DefaultRunProperties=revised[1], MaxConcurrentRuns=0
    ))
    assert got == (
        "InvalidInputException", "MaxConcurrentRuns should be greater than or equal to 1 if present."
    ), f"UpdateWorkflow with MaxConcurrentRuns 0 answered {got!r}"
    after_refusal = _definition(glue, name)
    assert after_refusal == original, (
        f"a refused update changed the workflow to {after_refusal!r}; expected {original!r}"
    )

    glue.update_workflow(
        Name=name, Description=revised[0], DefaultRunProperties=revised[1], MaxConcurrentRuns=1
    )
    after_update = _definition(glue, name)
    assert after_update == (*revised, 1), (
        f"the accepted update read back as {after_update!r}, expected {(*revised, 1)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
