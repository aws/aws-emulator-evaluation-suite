"""get-parameters-by-path-path-without-leading-slash-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-path-without-leading-slash-rejected"
GROUP = "grammar"
SERVICES = ["ssm"]

_REQUIREMENTS = (
    "The parameter doesn't meet the parameter name requirements. "
    'The parameter name must begin with a forward slash "/". '
    'It can\'t be prefixed with \\"aws\\" or \\"ssm\\" (case-insensitive). '
    "It must use only letters, numbers, or the following symbols: "
    ". (period), - (hyphen), _ (underscore). Special characters are not allowed. "
    'All sub-paths, if specified, must use the forward slash symbol "/". '
    "Valid example: /get/parameters2-/by1./path0_."
)


def _code_and_message(fn) -> tuple[str, str]:
    """The error ``fn`` raises as (code, message); an answer raises instead, quoting it."""
    try:
        listed = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, got an answer: {listed!r}")


def _remove(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _names(ssm, path: str, recursive: bool) -> list[str]:
    """Every name GetParametersByPath returns for ``path``, following NextToken."""
    found: list[str] = []
    token = None
    for _ in range(10):
        req = {"Path": path, "Recursive": recursive, "MaxResults": 10}
        if token:
            req["NextToken"] = token
        page = ssm.get_parameters_by_path(**req)
        found += [p["Name"] for p in page["Parameters"]]
        token = page.get("NextToken")
        if not token:
            return sorted(found)
    raise AssertionError(f"listing {path!r} still returned a NextToken after 10 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Path must begin with a forward slash: the slashed hierarchy lists the entries written
    under it, and the same hierarchy without its leading slash is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-hierarchies.html
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-noslash")
    written = sorted([f"{root}/one", f"{root}/sub/two"])
    for name in written:
        ctx.on_cleanup(lambda n=name: _remove(ssm, n))
        ssm.put_parameter(Name=name, Value="kept", Type="String",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])

    deadline = time.monotonic() + 60
    while (every := _names(ssm, root, True)) != written:
        if time.monotonic() > deadline:
            raise AssertionError(f"the recursive read listed {every!r} after 60s, want {written!r}")
        time.sleep(2)

    for recursive in (False, True):
        got = _code_and_message(
            lambda r=recursive: ssm.get_parameters_by_path(Path=root[1:], Recursive=r))
        assert got == ("ValidationException", _REQUIREMENTS), (
            f"the hierarchy without its leading slash (Recursive={recursive}) gave {got!r}"
        )

    one_level = _names(ssm, root, False)
    assert one_level == [f"{root}/one"], (
        f"the one-level read of the slashed hierarchy listed {one_level!r}"
    )
    nested = _names(ssm, f"{root}/sub", False)
    assert nested == [f"{root}/sub/two"], f"the nested level listed {nested!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
