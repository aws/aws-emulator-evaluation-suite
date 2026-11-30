"""list-notebook-executions-unissued-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-notebook-executions-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["emr"]

_FORGED = "Zm9yZ2VkLXBhZ2UtdG9rZW4="


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"a Marker no call issued was accepted: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListNotebookExecutions accepts only a Marker a previous call returned: a forged one is
    refused with ValidationException, while the same filtered call without it is answered.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListNotebookExecutions.html
    """
    emr = ctx.client("emr")

    first = emr.list_notebook_executions(Status="FINISHED")
    assert isinstance(first.get("NotebookExecutions"), list), (
        f"an unmarked ListNotebookExecutions carried no NotebookExecutions list: {sorted(first)!r}"
    )

    code, status, message = _refusal(
        lambda: emr.list_notebook_executions(Status="FINISHED", Marker=_FORGED)
    )
    assert (code, status, message) == (
        "ValidationException", 400, f"Marker '{_FORGED}' is not valid."
    ), f"a forged Marker drew {(code, status, message)!r}"

    again = emr.list_notebook_executions(Status="FINISHED")
    assert isinstance(again.get("NotebookExecutions"), list), (
        f"after the refusal the unmarked call carried no NotebookExecutions list: {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
