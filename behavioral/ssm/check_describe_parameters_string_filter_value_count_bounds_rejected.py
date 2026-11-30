"""describe-parameters-string-filter-value-count-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-string-filter-value-count-bounds-rejected"
GROUP = "parameter-filters"
SERVICES = ["ssm"]

VALUE_CEILING = 50


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _names(ssm, filters):
    pages = ssm.get_paginator("describe_parameters").paginate(ParameterFilters=filters)
    return sorted(p["Name"] for page in pages for p in page["Parameters"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ParameterStringFilter takes 1 to 50 Values: fifty still find the parameter they name,
    while fifty-one and an empty list are refused as validation errors.
    """
    ssm = ctx.client("ssm")
    loose = ctx.client("ssm", config=Config(parameter_validation=False))
    root = "/" + ctx.unique_name("sim2real-pfvals-")
    target = f"{root}/kept"

    ssm.put_parameter(Name=target, Value="filter-me", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop(ssm, target))

    decoys = [f"{root}/missing-{i:02d}" for i in range(VALUE_CEILING)]
    at_ceiling = [target] + decoys[: VALUE_CEILING - 1]
    full = [{"Key": "Name", "Option": "Equals", "Values": at_ceiling}]
    found = []
    for attempt in range(8):
        found = _names(ssm, full)
        if found == [target]:
            break
        time.sleep(min(2 ** attempt, 8))
    assert found == [target], (
        f"a Name filter holding {len(at_ceiling)} values matched {found!r}, expected only the "
        "one parameter that exists"
    )

    over = [target] + decoys
    code, message = _refusal(lambda: ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": over}]))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(over)}]' at "
        "'parameterFilters.1.member.values' failed to satisfy constraint: Member must have "
        "length less than or equal to 50",
    ), f"{len(over)} filter values gave {code!r}: {message!r}"

    code, message = _refusal(lambda: loose.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": []}]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'parameterFilters.1.member.values' failed "
        "to satisfy constraint: Member must have length greater than or equal to 1",
    ), f"an empty filter value list gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
