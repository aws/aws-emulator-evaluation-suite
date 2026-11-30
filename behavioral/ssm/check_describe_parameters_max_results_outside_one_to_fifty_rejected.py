"""describe-parameters-max-results-outside-one-to-fifty-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-max-results-outside-one-to-fifty-rejected"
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


def _listed(ssm, scope: list, page_size: int) -> tuple[dict[str, str], int]:
    """(name -> description) of every parameter ``scope`` selects at ``page_size``, and the largest page."""
    seen: dict[str, str] = {}
    largest = 0
    kwargs = {"ParameterFilters": scope, "MaxResults": page_size}
    for _ in range(30):  # bounded: two parameters in a path of their own
        page = ssm.describe_parameters(**kwargs)
        largest = max(largest, len(page["Parameters"]))
        for meta in page["Parameters"]:
            seen[meta["Name"]] = meta.get("Description", "")
        token = page.get("NextToken")
        if not token:
            return seen, largest
        kwargs["NextToken"] = token
    raise AssertionError(f"listing at MaxResults={page_size} never ended; saw {sorted(seen)!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Parameter metadata lists at any MaxResults from 1 to 50 and refuses 0 and 51,
    so every listed parameter is reachable by paging without an out-of-range page size.
    """
    ssm = ctx.client("ssm")
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    path = "/" + ctx.unique_name("sim2real-behav-dp-")
    made = {f"{path}/alpha": "sim2real first entry", f"{path}/beta": "sim2real second entry"}
    for name, text in made.items():
        ssm.put_parameter(Name=name, Value="v", Type="String", Description=text)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    scope = [{"Key": "Path", "Option": "Recursive", "Values": [path]}]

    for size in (1, 50):
        seen, largest = _listed(ssm, scope, size)
        assert seen == made, f"MaxResults={size}: listed {seen!r}, expected {made!r}"
        assert largest <= size, f"MaxResults={size}: a page held {largest} entries"

    over = _refusal(lambda: ssm.describe_parameters(ParameterFilters=scope, MaxResults=51))
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '51' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), f"MaxResults=51 answered {over!r}"

    under = _refusal(lambda: raw.describe_parameters(ParameterFilters=scope, MaxResults=0))
    assert under == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxResults=0 answered {under!r}"

    batch = ssm.get_parameters(Names=sorted(made))
    assert sorted(p["Name"] for p in batch["Parameters"]) == sorted(made), (
        f"the listed parameters read back as {batch['Parameters']!r}"
    )
    assert batch["InvalidParameters"] == [], f"unresolved names: {batch['InvalidParameters']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
