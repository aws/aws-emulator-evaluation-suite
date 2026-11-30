"""get-parameters-by-path-max-results-outside-one-to-ten-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-max-results-outside-one-to-ten-rejected"
GROUP = "parameter-store"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was served: {answer!r}")


def _walk(ssm, path: str, page_size: int) -> tuple[dict[str, str], int]:
    """Every (name -> value) under ``path`` read at ``page_size``, and the largest page seen."""
    found: dict[str, str] = {}
    largest = 0
    kwargs = {"Path": path, "Recursive": True, "MaxResults": page_size}
    for _ in range(25):  # bounded: three parameters take at most a handful of pages
        page = ssm.get_parameters_by_path(**kwargs)
        largest = max(largest, len(page["Parameters"]))
        for p in page["Parameters"]:
            found[p["Name"]] = p["Value"]
        token = page.get("NextToken")
        if not token:
            return found, largest
        kwargs["NextToken"] = token
    raise AssertionError(f"paging {path!r} at MaxResults={page_size} never ended; saw {found!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A path read pages at any MaxResults from 1 to 10 and refuses 0 and 11 outright,
    so a caller can never ask for an empty or an oversized page of parameter values.
    """
    ssm = ctx.client("ssm")
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    path = "/" + ctx.unique_name("sim2real-behav-gpbp-")
    written = {f"{path}/cfg/item-{i}": f"setting-{i}" for i in range(3)}
    for name, value in written.items():
        ssm.put_parameter(Name=name, Value=value, Type="String")
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    for size in (1, 10):
        found, largest = _walk(ssm, path, size)
        assert found == written, (
            f"MaxResults={size}: the subtree read back as {found!r}, expected {written!r}"
        )
        assert largest <= size, f"MaxResults={size}: a page held {largest} parameters"

    over = _refusal(lambda: ssm.get_parameters_by_path(Path=path, Recursive=True, MaxResults=11))
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '11' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 10",
    ), f"MaxResults=11 answered {over!r}"

    under = _refusal(lambda: raw.get_parameters_by_path(Path=path, Recursive=True, MaxResults=0))
    assert under == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxResults=0 answered {under!r}"

    after, _ = _walk(ssm, path, 10)
    assert after == written, f"after the refusals the subtree read {after!r}, expected {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
