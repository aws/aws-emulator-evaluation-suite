"""w22n-malformed-instance-id-filter-rejected-while-an-unknown-id-matches-nothing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-malformed-instance-id-filter-rejected-while-an-unknown-id-matches-nothing"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The `InstanceIds` filter's well-formed shapes — current 17-hex `i-`, legacy 8-hex `i-`, and
    managed-instance `mi-` — each match nothing for an unknown id; a malformed value anywhere in a
    mixed `Values` list voids the WHOLE filter with InvalidInstanceId, regardless of its position.
    """
    ssm = ctx.client("ssm")
    good = "i-0123456789abcdef0"
    bad = "i-zzz"

    for shape, value in (
        ("current 17-hex", good),
        ("legacy 8-hex", "i-01234567"),
        ("managed-instance mi-", "mi-01234567890123456"),
    ):
        rows = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [value]}])["InstanceInformationList"]
        assert rows == [], (
            f"a well-formed unknown id in the {shape} shape must match nothing, got {rows!r}"
        )

    expected = (
        "InvalidInstanceId",
        "Value at 'instanceId' failed to satisfy constraint: Member must satisfy regular expression "
        r"pattern: (^i-(\w{8}|\w{17})$)|(^mi-\w{17}$)",
    )
    for label, values in (("malformed first", [bad, good]), ("malformed second", [good, bad])):
        got = _error(lambda v=values: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": v}]))
        assert got == expected, (
            f"a malformed id ({label}) alongside a well-formed one must void the WHOLE filter with "
            f"{expected!r}, got {got!r}"
        )


def _error(fn):
    """Call fn(); return its botocore (code, message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
