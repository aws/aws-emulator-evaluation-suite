"""get-parameters-by-path-empty-segment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-empty-segment-rejected"
GROUP = "grammar"
SERVICES = ["ssm"]


_QUOTED = '\\"aws\\" or \\"ssm\\"'
_MALFORMED = (
    f"The parameter doesn't meet the parameter name requirements. "
    f'The parameter name must begin with a forward slash "/". '
    f"It can't be prefixed with {_QUOTED} (case-insensitive). "
    f"It must use only letters, numbers, or the following symbols: . (period), - (hyphen), "
    f"_ (underscore). Special characters are not allowed. "
    f'All sub-paths, if specified, must use the forward slash symbol "/". '
    f"Valid example: /get/parameters2-/by1./path0_."
)


def _failure(fn) -> tuple[str, str]:
    """Run ``fn`` expecting a refusal; return its code and message, or raise on success."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted with {reply!r}")


def _delete(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _values(ssm, path: str) -> dict[str, str]:
    """Name to value for one level under ``path``, across every page."""
    out: dict[str, str] = {}
    args = {"Path": path, "MaxResults": 5}
    for _ in range(10):
        resp = ssm.get_parameters_by_path(**args)
        out.update({p["Name"]: p["Value"] for p in resp["Parameters"]})
        if "NextToken" not in resp:
            return out
        args["NextToken"] = resp["NextToken"]
    raise AssertionError(f"{path!r} kept paging past 10 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A trailing slash on a Path reads the same level, but an empty segment (two slashes in a row)
    is refused with ValidationException rather than read as the level it collapses to.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-hierarchies.html
    """
    ssm = ctx.client("ssm")
    top = "/" + ctx.unique_name("sim2real-dblslash")
    level = f"{top}/tier"
    member = f"{level}/item"
    ctx.on_cleanup(lambda n=member: _delete(ssm, n))
    ssm.put_parameter(Name=member, Value="in-tier", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])

    want = {member: "in-tier"}
    deadline = time.monotonic() + 60
    while (seen := _values(ssm, level)) != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"the level listed {seen!r} after 60s, expected {want!r}")
        time.sleep(2)

    trailing = _values(ssm, level + "/")
    assert trailing == want, f"the level with a trailing slash listed {trailing!r}"

    doubled = f"{top}//tier"
    got = _failure(lambda: ssm.get_parameters_by_path(Path=doubled))
    assert got == ("ValidationException", _MALFORMED), (
        f"a Path with an empty segment gave {got!r}"
    )
    got_recursive = _failure(lambda: ssm.get_parameters_by_path(Path=doubled, Recursive=True))
    assert got_recursive == got, (
        f"the recursive read of the same Path gave {got_recursive!r}, the one-level read {got!r}"
    )

    whole = ssm.get_parameter(Name=member)["Parameter"]
    assert (whole["Value"], whole["Version"]) == ("in-tier", 1), (
        f"the entry read back as value={whole['Value']!r} version={whole['Version']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
