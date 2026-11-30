"""delete-parameter-empty-name-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameter-empty-name-rejected"
GROUP = "parameter-store"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteParameter refuses an empty Name as invalid input and deletes nothing; the parameter
    is then deleted by its own name, after which reading or deleting it again finds nothing.
    """
    ssm = ctx.client("ssm")
    # The SDK enforces the 1-character minimum locally; the empty Name must reach the service.
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    name = "/" + ctx.unique_name("sim2real-delname-") + "/setting"

    ssm.put_parameter(
        Name=name, Value="kept", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    got_empty = _refusal(lambda: raw.delete_parameter(Name=""))
    want_empty = (
        "ValidationException",
        "1 validation error detected: Value '' at 'name' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got_empty == want_empty, f"an empty Name gave {got_empty!r}, expected {want_empty!r}"

    kept = ssm.get_parameter(Name=name)["Parameter"]
    assert (kept["Name"], kept["Value"], kept["Version"]) == (name, "kept", 1), (
        f"the refused delete disturbed the parameter: {kept!r}"
    )

    ssm.delete_parameter(Name=name)
    gone = _refusal(lambda: ssm.get_parameter(Name=name))
    assert gone == ("ParameterNotFound", ""), f"after the delete GetParameter gave {gone!r}"
    again = _refusal(lambda: ssm.delete_parameter(Name=name))
    assert again == ("ParameterNotFound", ""), f"a second delete of the name gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
