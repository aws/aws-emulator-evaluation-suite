"""remediation-execution-status-unissued-page-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remediation-execution-status-unissued-page-token-rejected"
GROUP = "pagination"
SERVICES = ["config"]

# Plain text no Config page ever handed out.
_UNISSUED_TOKEN = "unissued-page-marker-0001"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A page token Config never issued is refused as InvalidNextTokenException with no message, before
    the rule is looked up; without the token the same rule name is refused for lacking a remediation.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeRemediationExecutionStatus.html
    """
    cfg = ctx.client("config")
    rule = ctx.unique_name("sim2real-behav-cfg-rule-")

    got = _refusal(
        lambda: cfg.describe_remediation_execution_status(
            ConfigRuleName=rule, NextToken=_UNISSUED_TOKEN
        )
    )
    assert got == ("InvalidNextTokenException", ""), (
        f"an unissued page token was answered with {got!r}"
    )

    control = _refusal(lambda: cfg.describe_remediation_execution_status(ConfigRuleName=rule))
    expected = (
        "NoSuchRemediationConfigurationException",
        f"There is no RemediationConfiguration setup for AWS Config rule {rule}.",
    )
    assert control == expected, f"the same request without a page token answered {control!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
