"""describe-parameters-legacy-filter-path-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-legacy-filter-path-key-rejected"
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


def _names_matching(ssm, **filters):
    """Every parameter name DescribeParameters lists for ``filters``, across all pages."""
    found = []
    for page in ssm.get_paginator("describe_parameters").paginate(**filters):
        found.extend(p["Name"] for p in page["Parameters"])
    return found


def _until_listed(ssm, name, **filters):
    """Poll DescribeParameters until ``name`` is listed under ``filters``; return the listing."""
    seen = []
    for attempt in range(10):
        seen = _names_matching(ssm, **filters)
        if name in seen:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"{name!r} never listed under {filters!r}; last listing {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The legacy Filters list accepts only the Name, Type and KeyId keys: Path, which the newer
    ParameterFilters list accepts for the same search, is refused there with a validation error.
    """
    ssm = ctx.client("ssm")
    folder = "/" + ctx.unique_name("sim2real-dpfk-")
    name = f"{folder}/leaf"

    ssm.put_parameter(
        Name=name, Value="alpha", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    by_name = _until_listed(ssm, name, Filters=[{"Key": "Name", "Values": [name]}])
    assert by_name == [name], f"the legacy Name filter listed {by_name!r}, expected only {name!r}"

    by_path = _until_listed(
        ssm, name, ParameterFilters=[{"Key": "Path", "Option": "OneLevel", "Values": [folder]}]
    )
    assert by_path == [name], f"the Path parameter filter listed {by_path!r}, expected {name!r}"

    code, message = _refusal(
        lambda: ssm.describe_parameters(Filters=[{"Key": "Path", "Values": [folder]}])
    )
    assert code == "ValidationException", f"a legacy Path filter key was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value 'Path' at 'filters.1.member.key' failed to satisfy "
        "constraint: Member must satisfy enum value set: [Name, KeyId, Type]"
    ), f"a legacy Path filter key was refused with message {message!r}"

    by_type = _until_listed(
        ssm, name,
        Filters=[{"Key": "Name", "Values": [name]}, {"Key": "Type", "Values": ["String"]}],
    )
    assert by_type == [name], f"the legacy Name+Type filters listed {by_type!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
