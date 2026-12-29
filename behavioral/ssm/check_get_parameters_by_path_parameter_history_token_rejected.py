"""get-parameters-by-path-parameter-history-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-parameter-history-token-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_FOREIGN = "NextToken is incompatible with the provided query conditions."


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted and answered {answer!r}")


def _versions(ssm, name: str, token: str | None = None) -> list[int]:
    """Version numbers GetParameterHistory returns for ``name`` one per page, following tokens."""
    seen: list[int] = []
    for _ in range(25):
        req = {"Name": name, "MaxResults": 1}
        if token:
            req["NextToken"] = token
        page = ssm.get_parameter_history(**req)
        seen.extend(v["Version"] for v in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError(f"GetParameterHistory of {name!r} kept issuing tokens for 25 pages")


def _listed(ssm, path: str, ctx) -> list[dict]:
    """GetParametersByPath of ``path`` once it lists something; a new parameter lists shortly."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        found = ssm.get_parameters_by_path(Path=path)["Parameters"]
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"GetParametersByPath of {path!r} stayed empty")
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
    """GetParametersByPath refuses a NextToken that GetParameterHistory issued with
    InvalidNextToken, while that token still pages the parameter's history it came from.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
    """
    ssm = ctx.client("ssm")
    folder = "/" + ctx.unique_name("sim2real-histtok")
    name = f"{folder}/setting"

    ctx.on_cleanup(lambda n=name: ssm.delete_parameters(Names=[n]))
    ssm.put_parameter(
        Name=name, Value="first", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    for value in ("second", "third"):
        ssm.put_parameter(Name=name, Value=value, Type="String", Overwrite=True)

    # Positive control: the path read serves the latest value of the one parameter.
    listed = _listed(ssm, folder, ctx)
    assert [(p["Name"], p["Value"], p["Version"]) for p in listed] == [(name, "third", 3)], (
        f"GetParametersByPath of {folder!r} returned {listed!r}"
    )

    history_deadline = time.monotonic() + 60.0
    while sorted(_versions(ssm, name)) != [1, 2, 3]:
        if time.monotonic() > history_deadline:
            raise AssertionError(f"the history of {name!r} never listed versions 1..3")
        time.sleep(2)

    opening = ssm.get_parameter_history(Name=name, MaxResults=1)
    first = [v["Version"] for v in opening["Parameters"]]
    token = opening.get("NextToken")
    assert token, f"one of three versions per page came back with no NextToken: {opening!r}"

    got = _refused(
        lambda: ssm.get_parameters_by_path(Path=folder, MaxResults=1, NextToken=token)
    )
    assert got == ("InvalidNextToken", _FOREIGN), (
        f"a GetParameterHistory token sent to GetParametersByPath answered {got!r}"
    )

    # The token keeps working for the history it was issued for, and covers every version once.
    rest = _versions(ssm, name, token)
    assert sorted(first + rest) == [1, 2, 3], (
        f"history page one {first!r} plus its continuation {rest!r} is not versions 1..3"
    )

    after = ssm.get_parameters_by_path(Path=folder, MaxResults=1)
    assert [p["Name"] for p in after["Parameters"]] == [name] and not after.get("NextToken"), (
        f"the same path read without the foreign token returned {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
