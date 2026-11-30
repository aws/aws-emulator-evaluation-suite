"""op-contract-describe-reserved-instances-offerings."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "op-contract-describe-reserved-instances-offerings"
GROUP = "error-semantics"
SERVICES = ["ec2"]


# sweep:never — AWS withdrew the subject: the capability is withdrawn or closed to new accounts, so the check asserts AWS's refusal.
# An emulator that implements the API fails it, so it is not scored.
@tags("axis:happy-path", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """DescribeReservedInstancesOfferings filtered by a1.large, standard and Linux/UNIX returns only
    matching offerings, the same query for m5.large returns none, and DryRun answers DryRunOperation
    with its exact message."""
    ec2 = ctx.client("ec2")

    resp = ec2.describe_reserved_instances_offerings(
        Filters=[{"Name": "instance-type", "Values": ["a1.large"]}],
        OfferingClass="standard",
        ProductDescription="Linux/UNIX",
    )
    assert "ReservedInstancesOfferings" in resp, f"missing ReservedInstancesOfferings key, got keys {list(resp)}"
    offerings = resp["ReservedInstancesOfferings"]
    assert isinstance(offerings, list), f"expected a list, got {type(offerings)!r}"
    assert len(offerings) > 0, (
        "positive control failed: expected at least one standard Linux/UNIX a1.large offering "
        "(AWS still lists these); got none, so the account/credentials/filter are suspect"
    )
    for offering in offerings:
        assert offering["InstanceType"] == "a1.large", (
            f"filter instance-type=a1.large leaked a {offering['InstanceType']} offering "
            f"({offering.get('ReservedInstancesOfferingId')})"
        )
        assert offering["OfferingClass"] == "standard", (
            f"filter OfferingClass=standard leaked a {offering['OfferingClass']} offering "
            f"({offering.get('ReservedInstancesOfferingId')})"
        )
        assert offering["ProductDescription"] == "Linux/UNIX", (
            f"filter ProductDescription=Linux/UNIX leaked a {offering['ProductDescription']} offering "
            f"({offering.get('ReservedInstancesOfferingId')})"
        )
        assert offering["ReservedInstancesOfferingId"], f"offering has no ReservedInstancesOfferingId: {offering!r}"
        assert offering["Duration"] in (31536000, 94608000), (
            f"expected Duration in (31536000, 94608000) seconds, got {offering['Duration']} "
            f"for offering {offering.get('ReservedInstancesOfferingId')}"
        )

    withdrawn = ec2.describe_reserved_instances_offerings(
        Filters=[{"Name": "instance-type", "Values": ["m5.large"]}],
        OfferingClass="standard",
        ProductDescription="Linux/UNIX",
    )["ReservedInstancesOfferings"]
    assert withdrawn == [], (
        "expected AWS's direct-purchase RI catalog for m5.large to be withdrawn (empty) — the same "
        f"query that finds a1.large offerings above returned {len(withdrawn)} m5.large offering(s), "
        "which means the withdrawal this check pins has reversed"
    )

    code, msg = _client_error(lambda: ec2.describe_reserved_instances_offerings(DryRun=True))
    assert code == "DryRunOperation", f"expected DryRunOperation, got {code}"
    expected_msg = "Request would have succeeded, but DryRun flag is set."
    assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"


def _client_error(fn):
    """Call fn(); return the (code, message) of the ClientError it raises. A success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
