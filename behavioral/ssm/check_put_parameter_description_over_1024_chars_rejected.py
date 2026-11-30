"""put-parameter-description-over-1024-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-description-over-1024-chars-rejected"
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


def _described(ssm, name: str) -> dict:
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )
    found = [p for page in pages for p in page["Parameters"] if p["Name"] == name]
    assert len(found) == 1, f"DescribeParameters listed {len(found)} entries named {name!r}"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A parameter Description of exactly 1024 characters is stored whole, while 1025 is refused
    on create and on overwrite, leaving no parameter and no new version behind.
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-desc")
    kept = f"{root}/at-limit"
    refused = f"{root}/over-limit"
    at_limit = ("Desc-" * 205)[:_LIMIT]
    over_limit = at_limit + "z"
    label = [{"Key": "sim2real", "Value": CHECK}]

    ctx.on_cleanup(_forget(ssm, kept))
    made = _write(lambda: ssm.put_parameter(
        Name=kept, Value="first", Type="String", Description=at_limit, Tags=label))
    assert made["Version"] == 1, f"the create minted version {made['Version']!r}, expected 1"

    stored = _described(ssm, kept)
    assert stored.get("Description") == at_limit, (
        f"DescribeParameters returned a Description of {len(stored.get('Description', ''))} "
        f"characters, expected the {_LIMIT} that were written"
    )

    code, message = _refusal(lambda: ssm.put_parameter(
        Name=kept, Value="second", Type="String", Description=over_limit, Overwrite=True))
    expected = (
        f"1 validation error detected: Value '{over_limit}' at 'description' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"an overwrite with a {_LIMIT + 1}-character Description answered {code!r}: {message[-160:]!r}"
    )
    current = ssm.get_parameter(Name=kept)["Parameter"]
    assert (current["Value"], current["Version"]) == ("first", 1), (
        f"the refused overwrite changed the parameter to {current['Value']!r} "
        f"version {current['Version']!r}"
    )
    history = ssm.get_parameter_history(Name=kept)["Parameters"]
    assert [(h["Version"], h.get("Description")) for h in history] == [(1, at_limit)], (
        f"history holds versions {[h['Version'] for h in history]!r} after the refused overwrite"
    )

    ctx.on_cleanup(_forget(ssm, refused))
    code, message = _refusal(lambda: ssm.put_parameter(
        Name=refused, Value="never", Type="String", Description=over_limit, Tags=label))
    assert (code, message) == ("ValidationException", expected), (
        f"a create with a {_LIMIT + 1}-character Description answered {code!r}: {message[-160:]!r}"
    )
    code, message = _refusal(lambda: ssm.get_parameter(Name=refused))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"reading the refused create answered {code!r}: {message!r}, expected ParameterNotFound"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
