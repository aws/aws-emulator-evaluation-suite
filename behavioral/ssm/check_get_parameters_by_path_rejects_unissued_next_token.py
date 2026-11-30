"""get-parameters-by-path-rejects-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["ssm"]

_LEAVES = ("alpha", "bravo", "charlie")


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop_parameters(ssm, names: list[str]) -> None:
    """Delete the check's parameters; a name already gone is reported, not raised, by AWS."""
    ssm.delete_parameters(Names=names)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetParametersByPath pages through a hierarchy with the tokens it issues and refuses a
    NextToken it never issued with InvalidNextToken, returning no parameters for it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-pbp")
    names = [f"{root}/{leaf}" for leaf in _LEAVES]

    ctx.on_cleanup(lambda ns=list(names): _drop_parameters(ssm, ns))
    for i, name in enumerate(names):
        ssm.put_parameter(
            Name=name,
            Value=f"value-{i}",
            Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Positive control: walk the path one parameter per page with the tokens AWS hands back.
    seen: list[str] = []
    issued: list[str] = []
    token = None
    for _ in range(10):
        kwargs = {"Path": root, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ssm.get_parameters_by_path(**kwargs)
        seen.extend(p["Name"] for p in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            break
        issued.append(token)
    assert sorted(seen) == sorted(names), (
        f"paging with issued tokens returned {sorted(seen)!r}, expected {sorted(names)!r}"
    )
    assert len(seen) == len(set(seen)), f"a parameter was returned twice while paging: {seen!r}"
    assert issued, "three parameters at MaxResults=1 must yield at least one NextToken"

    # The same request with a token AWS never issued is refused outright.
    forged = "sim2real-token-that-was-never-issued"
    assert forged not in issued, "the forged token collided with an issued one"
    got = _refusal(
        lambda: ssm.get_parameters_by_path(Path=root, MaxResults=1, NextToken=forged)
    )
    assert got == ("InvalidNextToken", f"The following token is invalid: {forged}."), (
        f"an unissued NextToken gave {got!r}"
    )

    # Its legal neighbour, the first issued token, still resumes the listing afterwards.
    resumed = ssm.get_parameters_by_path(Path=root, MaxResults=1, NextToken=issued[0])
    resumed_names = [p["Name"] for p in resumed["Parameters"]]
    assert resumed_names == [seen[1]], (
        f"the first issued token resumed with {resumed_names!r}, expected the second page "
        f"{[seen[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
