"""get-parameters-by-path-space-inside-path-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-space-inside-path-rejected"
GROUP = "grammar"
SERVICES = ["ssm"]

_NAME_RULES = (
    "The parameter doesn't meet the parameter name requirements. The parameter name must begin"
    ' with a forward slash "/". It can\'t be prefixed with \\"aws\\" or \\"ssm\\"'
    " (case-insensitive). It must use only letters, numbers, or the following symbols:"
    " . (period), - (hyphen), _ (underscore). Special characters are not allowed. All sub-paths,"
    ' if specified, must use the forward slash symbol "/". Valid example: /get/parameters2-/by1./path0_.'
)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raise when it is answered instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _under(ssm, path: str) -> list[tuple[str, str, int]]:
    """(name, value, version) of every entry GetParametersByPath lists one level under ``path``."""
    rows: list[tuple[str, str, int]] = []
    kwargs = {"Path": path}
    for _ in range(10):
        page = ssm.get_parameters_by_path(**kwargs)
        rows.extend((p["Name"], p["Value"], p["Version"]) for p in page["Parameters"])
        if not page.get("NextToken"):
            return sorted(rows)
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"{path!r} was still paging after 10 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetParametersByPath trims spaces around a Path and lists the same entries, but refuses a Path
    with a space between its characters with ValidationException.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
    """
    ssm = ctx.client("ssm")
    base = "/" + ctx.unique_name("sim2real-pathspace")
    leaf = f"{base}/entry"
    ctx.on_cleanup(lambda n=leaf: _drop(ssm, n))
    ssm.put_parameter(Name=leaf, Value="first", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    second = ssm.put_parameter(Name=leaf, Value="second", Type="String", Overwrite=True)
    assert second["Version"] == 2, f"the overwrite minted version {second['Version']!r}, expected 2"

    want = [(leaf, "second", 2)]
    deadline = time.monotonic() + 60
    while (plain := _under(ssm, base)) != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"the path read listed {plain!r} after 60s, expected {want!r}")
        time.sleep(2)

    padded = _under(ssm, f"  {base}  ")
    assert padded == want, f"a Path padded with spaces listed {padded!r}, expected {want!r}"

    split = len(base) // 2
    spaced = base[:split] + " " + base[split:]
    got = _refused(lambda: ssm.get_parameters_by_path(Path=spaced))
    assert got == ("ValidationException", _NAME_RULES), (
        f"a Path with an inner space gave {got!r}"
    )

    after = _under(ssm, base)
    assert after == want, f"after the refusal the path read listed {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
