"""vscan-instance-information-filter-rejects-a-malformed-instance-id."""
from __future__ import annotations

import datetime
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-instance-information-filter-rejects-a-malformed-instance-id"
GROUP = "managed-instance-lookup"
SERVICES = ["ec2", "ssm"]

_UNKNOWN_ID = "i-0123456789abcdef0"


def _error(fn):
    """The (code, message) of the refusal fn() must raise; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceInformation refuses a malformed InstanceIds value (InvalidInstanceId) and an
    unknown filter key, but returns an empty list for an unmanaged well-formed id; EC2 refuses the
    malformed id with its own code.
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")

    rows = ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [_UNKNOWN_ID]}])["InstanceInformationList"]
    assert rows == [], (
        f"control: a well-formed id naming no managed instance must return an empty list, got {rows!r}"
    )

    code, msg = _error(lambda: ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": ["not-an-instance-id"]}]))
    assert code == "InvalidInstanceId", (
        f"a malformed InstanceIds filter value must be refused with InvalidInstanceId, got {code!r}"
    )
    expected = (
        "Value at 'instanceId' failed to satisfy constraint: Member must satisfy regular expression "
        r"pattern: (^i-(\w{8}|\w{17})$)|(^mi-\w{17}$)"
    )
    assert msg == expected, f"expected the exact InvalidInstanceId message {expected!r}, got {msg!r}"
    code, msg = _error(lambda: ssm.describe_instance_information(
        Filters=[{"Key": "NotARealKey", "Values": ["x"]}]))
    assert code == "ValidationException", (
        f"an unknown filter key must be refused with ValidationException, got {code!r}"
    )
    assert msg == "NotARealKey filter Key is invalid.", f"expected the exact message, got {msg!r}"
    code, msg = _error(lambda: ec2.describe_instances(InstanceIds=["not-an-instance-id"]))
    assert code == "InvalidInstanceID.Malformed", (
        f"EC2 must refuse the same malformed id with InvalidInstanceID.Malformed, got {code!r}"
    )
    assert msg == 'Invalid id: "not-an-instance-id"', f"expected the exact EC2 message, got {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
