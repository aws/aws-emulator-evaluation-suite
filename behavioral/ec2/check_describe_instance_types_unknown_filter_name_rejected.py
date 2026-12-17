"""describe-instance-types-unknown-filter-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instance-types-unknown-filter-name-rejected"
GROUP = "instance-types"
SERVICES = ["ec2"]

_FILTER = "current-generation"
_UNKNOWN = "current-generations"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _selected(ec2, name: str, value: str) -> dict:
    """InstanceType -> CurrentGeneration for every type one filter selects, across all pages."""
    found = {}
    pages = ec2.get_paginator("describe_instance_types").paginate(
        Filters=[{"Name": name, "Values": [value]}],
        PaginationConfig={"PageSize": 100},
    )
    for page in pages:
        for item in page["InstanceTypes"]:
            found[item["InstanceType"]] = item["CurrentGeneration"]
    return found


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceTypes refuses a filter name it does not define with InvalidParameterValue,
    while the defined current-generation filter selects only matching types and a value outside
    true and false selects none.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceTypes.html
    """
    ec2 = ctx.client("ec2")

    current = _selected(ec2, _FILTER, "true")
    assert current, f"{_FILTER}=true selected no instance types"
    not_current = sorted(t for t, flag in current.items() if flag is not True)
    assert not not_current, f"{_FILTER}=true returned types not marked current: {not_current[:10]!r}"

    neither = _selected(ec2, _FILTER, "sometimes")
    assert neither == {}, f"{_FILTER}=sometimes selected {len(neither)} type(s): {sorted(neither)[:10]!r}"

    got = _refusal(
        lambda: ec2.describe_instance_types(Filters=[{"Name": _UNKNOWN, "Values": ["true"]}])
    )
    want = ("InvalidParameterValue", f"The filter '{_UNKNOWN}' is invalid")
    assert got == want, f"the undefined filter {_UNKNOWN!r} answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
