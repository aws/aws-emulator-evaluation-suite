"""delete-secret-force-true-with-recovery-window-rejected-while-force-false-schedules-it."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-secret-force-true-with-recovery-window-rejected-while-force-false-schedules-it"
GROUP = "deletion"
SERVICES = ["secretsmanager"]

_CONFLICT = "You can't use ForceDeleteWithoutRecovery in conjunction with RecoveryWindowInDays."
_MARKED = "You can't perform this operation on the secret because it was marked for deletion."
_WINDOW_DAYS = 9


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSecret refuses ForceDeleteWithoutRecovery=true beside RecoveryWindowInDays and leaves the
    secret readable; ForceDeleteWithoutRecovery=false beside it is no conflict: DescribeSecret shows
    DeletedDate, DeletionDate falls that many days after it, and RestoreSecret makes the value readable.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-delwin-")
    created = sm.create_secret(
        Name=name, SecretString="window-probe-value", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    arn = created["ARN"]
    ctx.on_cleanup(lambda a=arn: _force_delete(sm, a))

    first = sm.get_secret_value(SecretId=arn)
    assert first["SecretString"] == "window-probe-value", f"control read gave {first['SecretString']!r}"

    got = _refusal(lambda: sm.delete_secret(
        SecretId=arn, ForceDeleteWithoutRecovery=True, RecoveryWindowInDays=_WINDOW_DAYS))
    assert got == ("InvalidParameterException", _CONFLICT), f"force=true beside a window gave {got!r}"

    after_refusal = sm.describe_secret(SecretId=arn)
    assert "DeletedDate" not in after_refusal, (
        f"the refused delete still scheduled the secret: DeletedDate={after_refusal.get('DeletedDate')!r}"
    )
    still = sm.get_secret_value(SecretId=arn)
    assert still["SecretString"] == "window-probe-value", (
        f"the refused delete changed the value to {still['SecretString']!r}"
    )

    scheduled = sm.delete_secret(
        SecretId=arn, ForceDeleteWithoutRecovery=False, RecoveryWindowInDays=_WINDOW_DAYS)
    assert scheduled["ARN"] == arn, "DeleteSecret answered for a different secret"

    deadline = time.monotonic() + 60
    while True:
        described = sm.describe_secret(SecretId=arn)
        if "DeletedDate" in described or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert "DeletedDate" in described, "DescribeSecret never showed DeletedDate after the delete"
    span = abs(scheduled["DeletionDate"] - described["DeletedDate"] - dt.timedelta(days=_WINDOW_DAYS))
    assert span < dt.timedelta(minutes=1), (
        f"DeletionDate is not {_WINDOW_DAYS} days after DeletedDate (off by {span!r})"
    )
    blocked = _refusal(lambda: sm.get_secret_value(SecretId=arn))
    assert blocked == ("InvalidRequestException", _MARKED), f"reading the scheduled secret gave {blocked!r}"

    sm.restore_secret(SecretId=arn)
    restored = sm.get_secret_value(SecretId=arn)
    assert restored["SecretString"] == "window-probe-value", (
        f"after RestoreSecret the value read {restored['SecretString']!r}"
    )
    assert restored["VersionId"] == created["VersionId"], "RestoreSecret changed the current version"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
