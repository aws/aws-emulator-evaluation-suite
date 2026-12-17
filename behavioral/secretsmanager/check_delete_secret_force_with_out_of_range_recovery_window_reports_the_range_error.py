"""delete-secret-force-with-out-of-range-recovery-window-reports-the-range-error."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-secret-force-with-out-of-range-recovery-window-reports-the-range-error"
GROUP = "deletion"
SERVICES = ["secretsmanager"]

_RANGE = "The RecoveryWindowInDays value must be between 7 and 30 days (inclusive)."
_CONFLICT = "You can't use ForceDeleteWithoutRecovery in conjunction with RecoveryWindowInDays."
_GONE = "Secrets Manager can't find the specified secret."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _force_delete(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteSecret that both forces deletion and names a recovery window outside 7-30 days is
    refused for the window's range, not for the conflict (the losing refusal), and schedules nothing,
    while a 7-day window alone schedules its secret.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-delprec-")
    arn = sm.create_secret(
        Name=name, SecretString="precedence-value", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ARN"]
    ctx.on_cleanup(lambda a=arn: _force_delete(sm, a))

    only_range = _refusal(lambda: sm.delete_secret(SecretId=arn, RecoveryWindowInDays=3))
    assert only_range == ("InvalidParameterException", _RANGE), f"window 3 alone gave {only_range!r}"
    only_conflict = _refusal(lambda: sm.delete_secret(
        SecretId=arn, ForceDeleteWithoutRecovery=True, RecoveryWindowInDays=7))
    assert only_conflict == ("InvalidParameterException", _CONFLICT), (
        f"force beside an in-range window gave {only_conflict!r}"
    )

    both = _refusal(lambda: sm.delete_secret(
        SecretId=arn, ForceDeleteWithoutRecovery=True, RecoveryWindowInDays=3))
    assert both == ("InvalidParameterException", _RANGE), (
        f"force beside an out-of-range window gave {both!r}; the range refusal wins"
    )

    control = sm.create_secret(
        Name=ctx.unique_name("sim2real-delprec-c-"), SecretString="control-value",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda a=control: _force_delete(sm, a))
    sm.delete_secret(SecretId=control, RecoveryWindowInDays=7)
    deadline = time.monotonic() + 60
    while True:
        scheduled = sm.describe_secret(SecretId=control)
        if "DeletedDate" in scheduled or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert "DeletedDate" in scheduled, "a secret deleted with a 7-day window never showed DeletedDate"

    described = sm.describe_secret(SecretId=arn)
    assert "DeletedDate" not in described, (
        f"a refused delete scheduled the secret: DeletedDate={described.get('DeletedDate')!r}"
    )
    value = sm.get_secret_value(SecretId=arn)["SecretString"]
    assert value == "precedence-value", f"after the refusals the value read {value!r}"

    sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    deadline = time.monotonic() + 60
    while True:
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("the force-deleted secret still described after 60 s")
        time.sleep(1)
    assert gone == ("ResourceNotFoundException", _GONE), f"describing the deleted secret gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
