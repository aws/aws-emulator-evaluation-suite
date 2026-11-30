"""ec2mr-xrg-absent-instance-id-rejected-but-filter-returns-empty."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-absent-instance-id-rejected-but-filter-returns-empty"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']

_ABSENT = "i-0123456789abcdef0"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same absent instance id RAISES through InstanceIds and returns empty through Filters.

    A cross-region inventory walks regions where the instance genuinely does not exist, so which
    form it uses decides whether an empty region is a zero or a crash.
    """
    ec2 = ctx.client("ec2")

    # Form 1 — explicit ids. Absence is an error.
    try:
        ec2.describe_instances(InstanceIds=[_ABSENT])
        raise AssertionError(
            f"DescribeInstances(InstanceIds=[{_ABSENT!r}]) returned without raising for an "
            f"instance that does not exist; real AWS rejects an unknown id in this form"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        assert code == "InvalidInstanceID.Malformed", (
            f"an absent instance id raised {code!r}, expected 'InvalidInstanceID.Malformed' — real "
            f"EC2 reports this well-formed-but-unknown id as malformed rather than as not-found, "
            f"so a check asserting NotFound here would be asserting the documented shape and not "
            f"the observed one"
        )
        expected_message = f'Invalid id: "{_ABSENT}"'
        assert message == expected_message, (
            f"expected message {expected_message!r}, got {message!r}"
        )

    # Form 2 — the same id as a filter value. Absence is an empty result, not an error.
    by_filter = ec2.describe_instances(
        Filters=[{"Name": "instance-id", "Values": [_ABSENT]}]
    )
    assert by_filter["Reservations"] == [], (
        f"filtering on the absent id returned reservations "
        f"{[i['InstanceId'] for r in by_filter['Reservations'] for i in r['Instances']]!r}, "
        f"expected an empty list"
    )
    # It is a well-formed response, not a degenerate one: the key exists and is a list.
    assert isinstance(by_filter["Reservations"], list), (
        f"Reservations came back as {type(by_filter['Reservations']).__name__}, expected a list"
    )

    # Positive control: a filter that matches nothing for a DIFFERENT reason behaves the same way,
    # so the empty result is the filter contract rather than a special case for instance-id.
    by_tag = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real-xrg-absent", "Values": [ctx.unique_name("nothing-")]}]
    )
    assert by_tag["Reservations"] == [], (
        f"a tag filter matching nothing returned "
        f"{[i['InstanceId'] for r in by_tag['Reservations'] for i in r['Instances']]!r}, expected []"
    )

    # And a malformed id is rejected in the ids form too — the validation is on the shape, so this
    # is the one code both an unknown and an unparseable id share.
    try:
        ec2.describe_instances(InstanceIds=["not-an-instance-id"])
        raise AssertionError(
            "DescribeInstances accepted 'not-an-instance-id' as an instance id"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        assert code == "InvalidInstanceID.Malformed", (
            f"a syntactically invalid instance id raised {code!r}, expected "
            f"'InvalidInstanceID.Malformed'"
        )
        expected_message = 'Invalid id: "not-an-instance-id"'
        assert message == expected_message, (
            f"expected message {expected_message!r}, got {message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
