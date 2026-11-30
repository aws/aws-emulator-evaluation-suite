"""describe-parameters-filter-key-over-132-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-filter-key-over-132-chars-rejected"
GROUP = "parameter-search"
SERVICES = ["ssm"]


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {answer!r}")


def _drop(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _listed(ssm, filters):
    """Every parameter name DescribeParameters lists for ``filters``, across all pages."""
    names = []
    for page in ssm.get_paginator("describe_parameters").paginate(ParameterFilters=filters):
        names.extend(p["Name"] for p in page["Parameters"])
    return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag filter whose Key is 132 characters (tag: plus a 128-character tag key) finds the
    tagged parameter; one character more is refused as exceeding the Key length limit.
    """
    ssm = ctx.client("ssm")
    token = ctx.unique_name("sim2real-dpkl-")
    tag_key = token + "-" + "q" * (127 - len(token))
    name = f"/{token}/probe"
    at_limit = "tag:" + tag_key
    past_limit = at_limit + "q"
    assert (len(tag_key), len(at_limit), len(past_limit)) == (128, 132, 133)

    ssm.put_parameter(
        Name=name, Value="v", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": tag_key, "Value": "on"}],
    )
    ctx.on_cleanup(_drop(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    accepted = [{"Key": at_limit, "Values": ["on"]}]
    found = []
    for attempt in range(10):
        found = _listed(ssm, accepted)
        if name in found:
            break
        time.sleep(min(2 ** attempt, 8))
    assert found == [name], f"the 132-character tag filter listed {found!r}, expected [{name!r}]"

    code, message = _refusal(
        lambda: ssm.describe_parameters(ParameterFilters=[{"Key": past_limit, "Values": ["on"]}])
    )
    assert code == "ValidationException", f"a 133-character filter key was refused with {code!r}"
    assert message == (
        f"1 validation error detected: Value '{past_limit}' at 'parameterFilters.1.member.key' "
        "failed to satisfy constraint: Member must have length less than or equal to 132"
    ), f"a 133-character filter key was refused with message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
