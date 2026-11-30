"""describe-parameters-filter-value-over-1024-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-filter-value-over-1024-chars-rejected"
GROUP = "parameter-store-limits"
SERVICES = ["ssm"]

_LIMIT = 1024


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _write(fn, attempts: int = 6):
    """Run a Parameter Store write, backing off while the service answers TooManyUpdates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as err:
            if err.response["Error"]["Code"] != "TooManyUpdates" or attempt == attempts - 1:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _forget(ssm, name: str):
    """Cleanup deleting parameter ``name``; only ParameterNotFound counts as already gone."""

    def drop() -> None:
        try:
            ssm.delete_parameter(Name=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ParameterNotFound":
                raise

    return drop


def _names_matching(ssm, values: list) -> set:
    pages = ssm.get_paginator("describe_parameters").paginate(
        Filters=[{"Key": "Name", "Values": values}]
    )
    return {p["Name"] for page in pages for p in page["Parameters"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DescribeParameters Name filter whose value list holds a 1024-character value still
    matches the other listed name, while a 1025-character value is refused outright.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-filterlen") + "/listed"
    at_limit = ("/filler" * 147)[:_LIMIT]
    over_limit = at_limit + "f"

    ctx.on_cleanup(_forget(ssm, name))
    _write(lambda: ssm.put_parameter(
        Name=name, Value="findme", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]))

    deadline = time.monotonic() + 60
    # A freshly written parameter can take a moment to appear in DescribeParameters.
    while name not in (found := _names_matching(ssm, [name, at_limit])):
        assert time.monotonic() < deadline, (
            f"a Name filter of [own name, {_LIMIT}-character value] never listed the parameter; "
            f"it listed {len(found)} other parameter(s)"
        )
        time.sleep(2)
    assert found == {name}, (
        f"the Name filter listed {len(found)} parameters, expected only the one created"
    )

    code, message = _refusal(lambda: ssm.describe_parameters(
        Filters=[{"Key": "Name", "Values": [name, over_limit]}]))
    expected = (
        f"1 validation error detected: Value '[{name}, {over_limit}]' at "
        "'filters.1.member.values' failed to satisfy constraint: Member must satisfy constraint: "
        f"[Member must have length less than or equal to {_LIMIT}, "
        "Member must have length greater than or equal to 1]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_LIMIT + 1}-character filter value answered {code!r}: {message[-200:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
