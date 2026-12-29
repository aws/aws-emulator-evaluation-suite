"""create-user-expiration-days-past-maximum-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-expiration-days-past-maximum-rejected"
GROUP = "validation"
SERVICES = ["chime-sdk-identity"]

# The service is published only in us-east-1 and eu-central-1, so the check is pinned to one of them.
_REGION = "us-east-1"
_MAX_DAYS = 5475
# DescribeAppInstanceUser answers a user that does not exist with this refusal.
_NO_SUCH_USER = "You are not allowed to make this request."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAppInstanceUser refuses ExpirationDays one past its 5475-day maximum with
    ValidationException and creates no user; the same id at exactly 5475 days is accepted.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_ExpirationSettings.html
    """
    chime = ctx.client("chime-sdk-identity", region=_REGION)
    marker = [{"Key": "sim2real", "Value": CHECK}]

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-exp-inst-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=marker,
    )["AppInstanceArn"]
    ctx.on_cleanup(
        _teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a), "NotFoundException")
    )

    user_id = ctx.unique_name("expiring-")
    user_arn = f"{instance_arn}/user/{user_id}"
    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(
        _teardown(lambda a=user_arn: chime.delete_app_instance_user(AppInstanceUserArn=a), "NotFoundException")
    )

    def create(days: int):
        return chime.create_app_instance_user(
            AppInstanceArn=instance_arn,
            AppInstanceUserId=user_id,
            Name="expiring user",
            ExpirationSettings={"ExpirationDays": days, "ExpirationCriterion": "CREATED_TIMESTAMP"},
            ClientRequestToken=uuid.uuid4().hex,
            Tags=marker,
        )

    refused = _refusal(lambda: create(_MAX_DAYS + 1))
    expected_msg = (
        f"1 validation error detected: Value '{_MAX_DAYS + 1}' at 'expirationSettings.expirationDays' "
        f"failed to satisfy constraint: Member must have value less than or equal to {_MAX_DAYS}"
    )
    assert refused == ("ValidationException", expected_msg), (
        f"ExpirationDays {_MAX_DAYS + 1} answered {refused!r}, expected ValidationException {expected_msg!r}"
    )

    absent = _refusal(lambda: chime.describe_app_instance_user(AppInstanceUserArn=user_arn))
    assert absent == ("ForbiddenException", _NO_SUCH_USER), (
        f"the refused create left a user behind: describe answered {absent!r}"
    )

    created_arn = create(_MAX_DAYS)["AppInstanceUserArn"]
    assert created_arn == user_arn, f"the at-limit create answered {created_arn!r}, expected {user_arn!r}"

    deadline = time.monotonic() + 60.0
    while True:
        try:
            got = chime.describe_app_instance_user(AppInstanceUserArn=user_arn)["AppInstanceUser"]
            break
        except ClientError as exc:
            # A new user may take a moment to reach the describe.
            if exc.response["Error"]["Code"] != "ForbiddenException" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)
    assert got.get("ExpirationSettings") == {
        "ExpirationDays": _MAX_DAYS,
        "ExpirationCriterion": "CREATED_TIMESTAMP",
    }, f"the at-limit user reads back ExpirationSettings {got.get('ExpirationSettings')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
