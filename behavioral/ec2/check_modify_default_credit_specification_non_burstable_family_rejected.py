"""modify-default-credit-specification-non-burstable-family-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-default-credit-specification-non-burstable-family-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_BURSTABLE = "t3"
_FIXED_PERFORMANCE = "m5"


def _refusal(call):
    """Run ``call`` and hand back ``(code, message)``; a call that goes through is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:ec2-default-credit-specification",
)
def run(ctx) -> None:
    """ModifyDefaultCreditSpecification accepts only burstable families: a fixed-performance family
    is refused with InvalidInstanceFamily, while a burstable family passes the same request's checks.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyDefaultCreditSpecification.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-how-to.html
    """
    ec2 = ctx.client("ec2")

    current = ec2.get_default_credit_specification(InstanceFamily=_BURSTABLE)[
        "InstanceFamilyCreditSpecification"
    ]
    assert current.get("InstanceFamily") == _BURSTABLE, (
        f"the default read for {_BURSTABLE} named family {current.get('InstanceFamily')!r}"
    )
    mode = current.get("CpuCredits")
    assert mode in ("standard", "unlimited"), f"{_BURSTABLE} default credit mode was {mode!r}"

    # Positive control without touching the account default: a dry run of the burstable family's
    # own current mode is authorised and valid, so it answers DryRunOperation.
    code, message = _refusal(
        lambda: ec2.modify_default_credit_specification(
            InstanceFamily=_BURSTABLE, CpuCredits=mode, DryRun=True
        )
    )
    assert (code, message) == (
        "DryRunOperation",
        "Request would have succeeded, but DryRun flag is set.",
    ), f"a dry run for the burstable family {_BURSTABLE} answered {(code, message)!r}"

    code, message = _refusal(
        lambda: ec2.modify_default_credit_specification(
            InstanceFamily=_FIXED_PERFORMANCE, CpuCredits="unlimited"
        )
    )
    expected = (
        "InvalidInstanceFamily",
        f"The {_FIXED_PERFORMANCE} instance family does not support Unlimited. Only burstable "
        "performance instance families support Unlimited. Change the instance family and try again.",
    )
    assert (code, message) == expected, (
        f"modifying the default for {_FIXED_PERFORMANCE} answered {(code, message)!r}, "
        f"expected {expected!r}"
    )

    # The refused modify left the burstable family's default where the first read found it.
    after = ec2.get_default_credit_specification(InstanceFamily=_BURSTABLE)[
        "InstanceFamilyCreditSpecification"
    ]
    assert after.get("CpuCredits") == mode, (
        f"the {_BURSTABLE} default moved from {mode!r} to {after.get('CpuCredits')!r} "
        "although only a dry run named it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
