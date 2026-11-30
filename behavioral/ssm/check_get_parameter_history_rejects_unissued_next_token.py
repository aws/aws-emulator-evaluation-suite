"""get-parameter-history-rejects-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameter-history-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["ssm"]

_FORGED = "sim2real-history-cursor-never-issued"
_VALUES = ("alpha", "bravo", "charlie")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_parameter(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _walk_history(ssm, name: str) -> tuple[list[tuple[int, str]], int]:
    """Every (version, value) across one-entry pages, and how many tokens were followed."""
    seen: list[tuple[int, str]] = []
    followed = 0
    kwargs = {"Name": name, "MaxResults": 1}
    for _ in range(10):
        page = ssm.get_parameter_history(**kwargs)
        seen.extend((p["Version"], p["Value"]) for p in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            return seen, followed
        kwargs["NextToken"] = token
        followed += 1
    raise AssertionError(f"history of 3 versions still paging after 10 pages: {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A parameter's history pages one version at a time through the tokens it issues,
    and a NextToken it never issued is refused with InvalidNextToken, changing nothing.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameterHistory.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-histpage-")

    ssm.put_parameter(Name=name, Value=_VALUES[0], Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop_parameter(ssm, n))
    for value in _VALUES[1:]:
        ssm.put_parameter(Name=name, Value=value, Type="String", Overwrite=True)

    seen, followed = _walk_history(ssm, name)
    expected = [(i + 1, v) for i, v in enumerate(_VALUES)]
    assert sorted(seen) == expected and len(seen) == len(expected), (
        f"one-entry pages yielded {seen!r}, expected each of {expected!r} exactly once"
    )
    assert followed == len(_VALUES) - 1, (
        f"followed {followed} issued tokens across 3 one-entry pages, expected 2"
    )

    got = _refusal(lambda: ssm.get_parameter_history(Name=name, MaxResults=1, NextToken=_FORGED))
    assert got == ("InvalidNextToken", f"The following token is invalid: {_FORGED}."), (
        f"an unissued NextToken gave {got!r}"
    )

    full = ssm.get_parameter_history(Name=name)
    versions = sorted((p["Version"], p["Value"]) for p in full["Parameters"])
    assert versions == expected, (
        f"after the refused page the history read {versions!r}, expected {expected!r}"
    )
    current = ssm.get_parameter(Name=name)["Parameter"]
    assert (current["Version"], current["Value"]) == (3, _VALUES[-1]), (
        f"current parameter is version {current['Version']!r} value {current['Value']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
