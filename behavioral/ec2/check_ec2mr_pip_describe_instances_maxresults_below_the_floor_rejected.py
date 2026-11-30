"""ec2mr-pip-describe-instances-maxresults-below-the-floor-rejected."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "ec2mr-pip-describe-instances-maxresults-below-the-floor-rejected"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstances refuses MaxResults below the documented floor of 5, and separately refuses
    an unknown filter name; when a single request carries both, the filter-name rejection wins and
    the MaxResults floor error is never reported.
    """

    ec2 = ctx.client("ec2")

    ok = ec2.describe_instances(MaxResults=5)
    assert "Reservations" in ok, (
        f"MaxResults=5 is the smallest accepted page size and must return a Reservations list; the "
        f"response carried keys {sorted(k for k in ok if k != 'ResponseMetadata')!r}"
    )
    assert isinstance(ok["Reservations"], list), (
        f"Reservations must be a list even when empty; got {type(ok['Reservations']).__name__}"
    )

    code_mr, msg_mr = _error(lambda: ec2.describe_instances(MaxResults=1))
    assert code_mr == "InvalidParameterValue", (
        f"MaxResults=1 is below the documented floor and must be refused with InvalidParameterValue; "
        f"got {code_mr!r}"
    )
    expected_mr = "Value ( 1 ) for parameter maxResults is invalid. Expecting a value greater than 5."
    assert msg_mr == expected_mr, f"expected the message {expected_mr!r}, got {msg_mr!r}"

    code_f, msg_f = _error(lambda: ec2.describe_instances(
        Filters=[{"Name": "bogus-filter-name", "Values": ["x"]}]))
    assert code_f == "InvalidParameterValue", (
        f"an unknown filter name must be refused with InvalidParameterValue; got {code_f!r}"
    )
    expected_f = "The filter 'bogus-filter-name' is invalid"
    assert msg_f == expected_f, f"expected the message {expected_f!r}, got {msg_f!r}"

    code_both, msg_both = _error(lambda: ec2.describe_instances(
        MaxResults=1, Filters=[{"Name": "bogus-filter-name", "Values": ["x"]}]))
    assert code_both == "InvalidParameterValue", (
        f"a request breaking both the filter name and the MaxResults floor at once must still be "
        f"refused with InvalidParameterValue; got {code_both!r}"
    )
    assert msg_both == expected_f, (
        f"when a request carries both an unknown filter name and a below-floor MaxResults, the "
        f"filter-name check runs first and must report the same message as the filter-only call "
        f"({expected_f!r}); got {msg_both!r} (the MaxResults-only message is {expected_mr!r})"
    )


def _error(fn):
    """The (code, message) botocore's ClientError carries; raises when fn() SUCCEEDS instead."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it, so there is no error: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
