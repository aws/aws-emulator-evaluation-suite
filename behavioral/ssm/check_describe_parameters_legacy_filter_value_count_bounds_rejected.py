"""describe-parameters-legacy-filter-value-count-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-legacy-filter-value-count-bounds-rejected"
GROUP = "parameter-filters"
SERVICES = ["ssm"]

LEGACY_VALUE_CAP = 50


def _rejected_with(call):
    """The (code, message) pair ``call`` is refused with; returning normally fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {outcome!r}")


def _remove_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _matched(ssm, values):
    pages = ssm.get_paginator("describe_parameters").paginate(
        Filters=[{"Key": "Name", "Values": values}])
    return sorted(p["Name"] for page in pages for p in page["Parameters"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A legacy Name filter of one or two Values finds its parameter, fifty are refused as invalid
    query conditions, and fifty-one or none fail the 1-to-50 length constraint.
    """
    ssm = ctx.client("ssm")
    unchecked = ctx.client("ssm", config=Config(parameter_validation=False))
    prefix = "/" + ctx.unique_name("sim2real-legacyvals-")
    real = f"{prefix}/present"

    ssm.put_parameter(Name=real, Value="legacy-filter", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_parameter(ssm, real))

    seen = []
    for attempt in range(8):
        seen = _matched(ssm, [real])
        if seen == [real]:
            break
        time.sleep(min(2 ** attempt, 8))
    assert seen == [real], f"a legacy Name filter naming the parameter listed {seen!r}"

    ghosts = [f"{prefix}/ghost-{n:02d}" for n in range(LEGACY_VALUE_CAP)]
    pair = _matched(ssm, [real, ghosts[0]])
    assert pair == [real], f"a legacy Name filter of two values listed {pair!r}"
    fifty = [real] + ghosts[: LEGACY_VALUE_CAP - 1]
    code, message = _rejected_with(lambda: ssm.describe_parameters(
        Filters=[{"Key": "Name", "Values": fifty}]))
    assert (code, message) == ("ValidationException", "The input query conditions are invalid."), (
        f"a legacy filter of {len(fifty)} values gave {code!r}: {message!r}"
    )

    fifty_one = [real] + ghosts
    code, message = _rejected_with(lambda: ssm.describe_parameters(
        Filters=[{"Key": "Name", "Values": fifty_one}]))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(fifty_one)}]' at "
        "'filters.1.member.values' failed to satisfy constraint: Member must have length less "
        "than or equal to 50",
    ), f"a legacy filter of {len(fifty_one)} values gave {code!r}: {message!r}"

    code, message = _rejected_with(lambda: unchecked.describe_parameters(
        Filters=[{"Key": "Name", "Values": []}]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'filters.1.member.values' failed to "
        "satisfy constraint: Member must have length greater than or equal to 1",
    ), f"a legacy filter with no values gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
