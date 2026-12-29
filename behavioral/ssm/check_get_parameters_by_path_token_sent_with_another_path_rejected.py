"""get-parameters-by-path-token-sent-with-another-path-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-token-sent-with-another-path-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_MISMATCH = (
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


def _walk(ssm, path: str, first_token: str | None = None) -> list[str]:
    """Names GetParametersByPath lists under ``path``, one per page, until no token comes back."""
    names: list[str] = []
    token = first_token
    for _ in range(25):
        req = {"Path": path, "MaxResults": 1}
        if token:
            req["NextToken"] = token
        page = ssm.get_parameters_by_path(**req)
        names.extend(p["Name"] for p in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"paging {path!r} still returned a token after 25 pages")


def _settled(ssm, path: str, expected: set[str], ctx) -> list[str]:
    """Pages ``path`` until it lists exactly ``expected``; new parameters may take a moment to list."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        names = _walk(ssm, path)
        if set(names) == expected:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"{path!r} lists {sorted(names)!r}, expected {sorted(expected)!r}")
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
    """A GetParametersByPath NextToken is bound to the Path that issued it: sent with another
    path it is refused with InvalidNextToken, and it still continues its own path afterwards.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
    """
    ssm = ctx.client("ssm")
    base = "/" + ctx.unique_name("sim2real-tokpath")
    left_path, right_path = f"{base}/left", f"{base}/right"
    left = [f"{left_path}/item{i}" for i in range(3)]
    right = [f"{right_path}/item{i}" for i in range(3)]

    everything = left + right
    ctx.on_cleanup(lambda ns=tuple(everything): ssm.delete_parameters(Names=list(ns)))
    for name in everything:
        ssm.put_parameter(
            Name=name, Value="token-binding", Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Positive control: each path pages to exactly its own three parameters, each once.
    for path, own in ((left_path, left), (right_path, right)):
        listed = _settled(ssm, path, set(own), ctx)
        assert len(listed) == len(own), f"{path!r} listed {listed!r}, a name more than once"

    first = ssm.get_parameters_by_path(Path=left_path, MaxResults=1)
    head = [p["Name"] for p in first["Parameters"]]
    token = first.get("NextToken")
    assert token, f"a one-item page of three parameters came back with no NextToken: {first!r}"

    got = _refused(
        lambda: ssm.get_parameters_by_path(Path=right_path, MaxResults=1, NextToken=token)
    )
    assert got == ("InvalidNextToken", _MISMATCH), (
        f"a token issued for {left_path!r} sent with {right_path!r} answered {got!r}"
    )

    # The refused request consumed nothing: the same token still finishes its own path.
    rest = _walk(ssm, left_path, token)
    assert sorted(head + rest) == sorted(left), (
        f"page one {head!r} plus the continuation {rest!r} is not exactly {sorted(left)!r}"
    )

    # The other path still pages with tokens it issued itself.
    again = _walk(ssm, right_path)
    assert sorted(again) == sorted(right), f"{right_path!r} then listed {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
