"""put-parameter-data-type-over-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-data-type-over-128-chars-rejected"
GROUP = "parameter-store-limits"
SERVICES = ["ssm"]

_LIMIT = 128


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
    """DataType text is stored and reported back, while a 129-character DataType fails the length
    constraint and a 128-character unsupported one is still refused; neither creates a parameter.
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-dtype")
    kept = f"{root}/text"
    long_name = f"{root}/over-limit"
    odd_name = f"{root}/unsupported"
    at_limit = ("dtype" * 26)[:_LIMIT]
    over_limit = at_limit + "q"
    label = [{"Key": "sim2real", "Value": CHECK}]

    ctx.on_cleanup(_forget(ssm, kept))
    made = _write(lambda: ssm.put_parameter(
        Name=kept, Value="plain", Type="String", DataType="text", Tags=label))
    assert made["Version"] == 1, f"the create minted version {made['Version']!r}, expected 1"
    read = ssm.get_parameter(Name=kept)["Parameter"]
    assert (read["Value"], read.get("DataType")) == ("plain", "text"), (
        f"GetParameter returned value {read['Value']!r} with DataType {read.get('DataType')!r}"
    )

    ctx.on_cleanup(_forget(ssm, long_name))
    code, message = _refusal(lambda: ssm.put_parameter(
        Name=long_name, Value="plain", Type="String", DataType=over_limit, Tags=label))
    expected = (
        f"1 validation error detected: Value '{over_limit}' at 'dataType' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_LIMIT + 1}-character DataType answered {code!r}: {message!r}"
    )

    ctx.on_cleanup(_forget(ssm, odd_name))
    code, message = _refusal(lambda: ssm.put_parameter(
        Name=odd_name, Value="plain", Type="String", DataType=at_limit, Tags=label))
    expected = (
        f"The following data type is not supported: {at_limit}. "
        "(Data type names are all lowercase.)"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_LIMIT}-character unsupported DataType answered {code!r}: {message!r}"
    )

    for name in (long_name, odd_name):
        code, message = _refusal(lambda n=name: ssm.get_parameter(Name=n))
        assert (code, message) == ("ParameterNotFound", ""), (
            f"reading a refused create answered {code!r}: {message!r}, expected ParameterNotFound"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
