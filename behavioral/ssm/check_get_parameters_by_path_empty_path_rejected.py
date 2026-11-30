"""get-parameters-by-path-empty-path-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-empty-path-rejected"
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


def _read_path(ssm, path: str) -> dict[str, str]:
    pages = ssm.get_paginator("get_parameters_by_path").paginate(Path=path, Recursive=True)
    return {p["Name"]: p["Value"] for page in pages for p in page["Parameters"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetParametersByPath refuses an empty Path as invalid input rather than reading from the
    root, while the check's own path returns exactly the values stored beneath it.
    """
    ssm = ctx.client("ssm")
    # The SDK enforces the 1-character minimum locally; the empty Path must reach the service.
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    base = "/" + ctx.unique_name("sim2real-pathlen-")
    stored = {f"{base}/alpha": "one", f"{base}/beta": "two"}
    for pname, value in stored.items():
        ssm.put_parameter(
            Name=pname, Value=value, Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(
            _teardown(lambda n=pname: ssm.delete_parameter(Name=n), "ParameterNotFound")
        )

    got_empty = _refusal(lambda: raw.get_parameters_by_path(Path=""))
    want_empty = (
        "ValidationException",
        "1 validation error detected: Value '' at 'path' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got_empty == want_empty, f"an empty Path gave {got_empty!r}, expected {want_empty!r}"

    own = _read_path(ssm, base)
    assert own == stored, f"the check's own path returned {own!r}, expected {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
