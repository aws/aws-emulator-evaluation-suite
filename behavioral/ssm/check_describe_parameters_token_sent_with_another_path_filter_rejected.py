"""describe-parameters-token-sent-with-another-path-filter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-token-sent-with-another-path-filter-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_STALE_QUERY = (
    "Query condition is inconsistent with the one that generated this token "
    "or the records no longer exist."
)


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted and answered {answer!r}")


def _under(path: str) -> list[dict]:
    """A ParameterFilters list selecting every parameter below ``path``."""
    return [{"Key": "Path", "Option": "Recursive", "Values": [path]}]


def _names(ssm, path: str, token: str | None = None) -> list[str]:
    """Parameter names DescribeParameters returns under ``path`` at one per page, token to token."""
    found: list[str] = []
    for _ in range(25):
        req = {"ParameterFilters": _under(path), "MaxResults": 1}
        if token:
            req["NextToken"] = token
        page = ssm.describe_parameters(**req)
        found.extend(p["Name"] for p in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"DescribeParameters under {path!r} kept issuing tokens for 25 pages")


def _converged(ssm, path: str, want: set[str], ctx) -> list[str]:
    """Polls until the listing under ``path`` is exactly ``want``, since new names index shortly."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        found = _names(ssm, path)
        if set(found) == want:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"under {path!r} DescribeParameters lists {sorted(found)!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A DescribeParameters NextToken is bound to the filters that issued it: under another Path
    filter it is refused with InvalidNextToken, and it still finishes its own listing after.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeParameters.html
    """
    ssm = ctx.client("ssm")
    top = "/" + ctx.unique_name("sim2real-dpfilter")
    north, south = f"{top}/north", f"{top}/south"
    north_names = [f"{north}/n{i}" for i in range(3)]
    south_names = [f"{south}/s{i}" for i in range(2)]

    created = north_names + south_names
    ctx.on_cleanup(lambda ns=tuple(created): ssm.delete_parameters(Names=list(ns)))
    for name in created:
        ssm.put_parameter(
            Name=name, Value="filter-binding", Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Positive control: each filter lists exactly its own parameters, each once.
    for path, own in ((north, north_names), (south, south_names)):
        listed = _converged(ssm, path, set(own), ctx)
        assert len(listed) == len(own), f"under {path!r} a name was listed twice: {listed!r}"

    opening = ssm.describe_parameters(ParameterFilters=_under(north), MaxResults=1)
    seen = [p["Name"] for p in opening["Parameters"]]
    token = opening.get("NextToken")
    assert token, f"one of three parameters per page came back without a NextToken: {opening!r}"

    got = _refused(
        lambda: ssm.describe_parameters(
            ParameterFilters=_under(south), MaxResults=1, NextToken=token
        )
    )
    assert got == ("InvalidNextToken", _STALE_QUERY), (
        f"a token issued under {north!r} sent with the filter {south!r} answered {got!r}"
    )

    # The refusal left the token usable for the filter it was issued for.
    remaining = _names(ssm, north, token)
    assert sorted(seen + remaining) == sorted(north_names), (
        f"first page {seen!r} and continuation {remaining!r} do not cover {sorted(north_names)!r}"
    )

    southern = _names(ssm, south)
    assert sorted(southern) == sorted(south_names), f"under {south!r} then: {southern!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
