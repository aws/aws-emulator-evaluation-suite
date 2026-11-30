"""describe-parameters-filter-option-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-filter-option-length-bounds-rejected"
GROUP = "parameter-filters"
SERVICES = ["ssm"]


def _code_and_text(call):
    """Error code and message of the refusal ``call`` must produce; a success raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


def _purge(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _listing(ssm, option, value):
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": option, "Values": [value]}])
    return sorted(p["Name"] for page in pages for p in page["Parameters"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A filter Option is 1 to 10 characters: the ten-character BeginsWith matches by prefix,
    while an eleven-character option and an empty one are refused.
    """
    ssm = ctx.client("ssm")
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    stem = "/" + ctx.unique_name("sim2real-optlen-")
    leaf = f"{stem}/entry"

    ssm.put_parameter(Name=leaf, Value="option-length", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _purge(ssm, leaf))

    hits = []
    for attempt in range(8):
        hits = _listing(ssm, "BeginsWith", stem)
        if hits == [leaf]:
            break
        time.sleep(min(2 ** attempt, 8))
    assert hits == [leaf], f"BeginsWith on the parameter's own prefix listed {hits!r}"

    long_option = "BeginsWithX"
    code, message = _code_and_text(lambda: ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": long_option, "Values": [stem]}]))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{long_option}' at "
        "'parameterFilters.1.member.option' failed to satisfy constraint: Member must have "
        "length less than or equal to 10",
    ), f"an {len(long_option)}-character option gave {code!r}: {message!r}"

    code, message = _code_and_text(lambda: raw.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "", "Values": [stem]}]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '' at 'parameterFilters.1.member.option' failed "
        "to satisfy constraint: Member must have length greater than or equal to 1",
    ), f"an empty option gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
