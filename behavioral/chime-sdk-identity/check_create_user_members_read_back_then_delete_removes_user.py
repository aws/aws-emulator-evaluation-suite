"""create-user-members-read-back-then-delete-removes-user."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-members-read-back-then-delete-removes-user"
GROUP = "representation"
SERVICES = ["chime-sdk-identity"]

# The service is published only in us-east-1 and eu-central-1, so the check is pinned to one of them.
_REGION = "us-east-1"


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


def _users(chime, instance_arn: str) -> list[dict]:
    out, token = [], None
    while True:
        page = chime.list_app_instance_users(
            AppInstanceArn=instance_arn, **({"NextToken": token} if token else {})
        )
        out.extend(page["AppInstanceUsers"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAppInstanceUser's Name, Metadata and ExpirationSettings read back unchanged; after
    DeleteAppInstanceUser the user leaves the list, its describe and update are refused.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_CreateAppInstanceUser.html
    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_DeleteAppInstanceUser.html
    """
    chime = ctx.client("chime-sdk-identity", region=_REGION)
    marker = [{"Key": "sim2real", "Value": CHECK}]

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-user-inst-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=marker,
    )["AppInstanceArn"]
    ctx.on_cleanup(
        _teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a), "NotFoundException")
    )

    user_id = ctx.unique_name("member-")
    name = "Ana María Example"
    metadata = '{"team": "north", "seats": 3}'
    expiration = {"ExpirationDays": 17, "ExpirationCriterion": "CREATED_TIMESTAMP"}
    user_arn = chime.create_app_instance_user(
        AppInstanceArn=instance_arn,
        AppInstanceUserId=user_id,
        Name=name,
        Metadata=metadata,
        ExpirationSettings=expiration,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=marker,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(
        _teardown(lambda a=user_arn: chime.delete_app_instance_user(AppInstanceUserArn=a), "NotFoundException")
    )
    assert user_arn == f"{instance_arn}/user/{user_id}", (
        f"user ARN {user_arn!r} is not the instance ARN followed by /user/{user_id}"
    )

    expected = {
        "AppInstanceUserArn": user_arn,
        "Name": name,
        "Metadata": metadata,
        "ExpirationSettings": expiration,
    }
    # A new user may take a moment to reach the describe: wait until it reads back as sent.
    deadline = time.monotonic() + 60.0
    while True:
        got = chime.describe_app_instance_user(AppInstanceUserArn=user_arn)["AppInstanceUser"]
        mismatched = {k: (v, got.get(k)) for k, v in expected.items() if got.get(k) != v}
        if not mismatched or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert not mismatched, f"describe differs from what was created (expected, got): {mismatched!r}"

    # A new user may take a moment to reach the list: wait until it appears.
    while True:
        summaries = [u for u in _users(chime, instance_arn) if u["AppInstanceUserArn"] == user_arn]
        if summaries or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert len(summaries) == 1, f"expected the user once in ListAppInstanceUsers, got {summaries!r}"
    assert (summaries[0].get("Name"), summaries[0].get("Metadata")) == (name, metadata), (
        f"the list summary differs from what was created: {summaries[0]!r}"
    )

    chime.delete_app_instance_user(AppInstanceUserArn=user_arn)

    # A delete may take a moment to reach every reader: wait until the describe stops serving it.
    deadline = time.monotonic() + 60.0
    while True:
        try:
            still = chime.describe_app_instance_user(AppInstanceUserArn=user_arn)["AppInstanceUser"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ForbiddenException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted user is still described: {still!r}")
        time.sleep(1.0)

    gone = "You are not allowed to make this request."
    described = _refusal(lambda: chime.describe_app_instance_user(AppInstanceUserArn=user_arn))
    assert described == ("ForbiddenException", gone), (
        f"describing the deleted user answered {described!r}, expected ForbiddenException {gone!r}"
    )
    updated = _refusal(
        lambda: chime.update_app_instance_user(AppInstanceUserArn=user_arn, Name="renamed", Metadata="")
    )
    assert updated == ("ForbiddenException", gone), (
        f"updating the deleted user answered {updated!r}, expected ForbiddenException {gone!r}"
    )
    while True:
        remaining = [u["AppInstanceUserArn"] for u in _users(chime, instance_arn)]
        if user_arn not in remaining:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted user is still listed: {remaining!r}")
        time.sleep(1.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
