"""put-parameter-allowed-pattern-over-1024-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-allowed-pattern-over-1024-chars-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An AllowedPattern of exactly 1024 characters is stored and enforced on later writes, while
    a 1025-character pattern is refused and creates nothing.
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-pattern")
    kept = f"{root}/at-limit"
    refused = f"{root}/over-limit"
    # Digits, then up to 508 optional trailing 'x' characters: 7 + 1016 + 1 characters.
    at_limit = "^[0-9]+" + "x?" * 508 + "$"
    # The same language written with {1,} and one optional 'x' fewer: 10 + 1014 + 1 characters.
    over_limit = "^[0-9]{1,}" + "x?" * 507 + "$"
    assert (len(at_limit), len(over_limit)) == (_LIMIT, _LIMIT + 1), "pattern lengths drifted"
    label = [{"Key": "sim2real", "Value": CHECK}]

    ctx.on_cleanup(_forget(ssm, kept))
    made = _write(lambda: ssm.put_parameter(
        Name=kept, Value="42xx", Type="String", AllowedPattern=at_limit, Tags=label))
    assert made["Version"] == 1, f"the create minted version {made['Version']!r}, expected 1"

    history = ssm.get_parameter_history(Name=kept)["Parameters"]
    assert [h.get("AllowedPattern") == at_limit for h in history] == [True], (
        f"history stored patterns of lengths {[len(h.get('AllowedPattern', '')) for h in history]!r}"
        f", expected one of {_LIMIT}"
    )

    code, message = _refusal(lambda: ssm.put_parameter(
        Name=kept, Value="42y", Type="String", AllowedPattern=at_limit, Overwrite=True))
    expected = f"Parameter value, cannot be validated against allowedPattern: {at_limit}"
    assert (code, message) == ("ParameterPatternMismatchException", expected), (
        f"a value outside the stored pattern answered {code!r}: {message[:160]!r}"
    )
    current = ssm.get_parameter(Name=kept)["Parameter"]
    assert (current["Value"], current["Version"]) == ("42xx", 1), (
        f"the refused value left {current['Value']!r} version {current['Version']!r}"
    )

    ctx.on_cleanup(_forget(ssm, refused))
    code, message = _refusal(lambda: ssm.put_parameter(
        Name=refused, Value="42", Type="String", AllowedPattern=over_limit, Tags=label))
    expected = (
        f"1 validation error detected: Value '{over_limit}' at 'allowedPattern' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_LIMIT + 1}-character AllowedPattern answered {code!r}: {message[-160:]!r}"
    )
    code, message = _refusal(lambda: ssm.get_parameter(Name=refused))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"reading the refused create answered {code!r}: {message!r}, expected ParameterNotFound"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
