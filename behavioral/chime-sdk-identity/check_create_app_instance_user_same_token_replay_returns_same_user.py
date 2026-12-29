"""create-app-instance-user-same-token-replay-returns-same-user."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-app-instance-user-same-token-replay-returns-same-user"
GROUP = "idempotency"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only from a few Regions, us-east-1 among them; the
# Region the check runs in has no endpoint for it.
_SERVICE_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, it returned {outcome!r}")


def _user_arns(chime, instance_arn: str, deadline: float) -> list[str]:
    """ARNs of every user under ``instance_arn``, all pages."""
    arns: list[str] = []
    token = None
    while True:
        kwargs = {"AppInstanceArn": instance_arn, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = chime.list_app_instance_users(**kwargs)
        arns.extend(u["AppInstanceUserArn"] for u in page["AppInstanceUsers"])
        token = page.get("NextToken")
        if not token:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError("ListAppInstanceUsers was still paging at the deadline")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateAppInstanceUser with identical parameters returns the same user and adds
    none; the same token with a different Name is a ConflictException that keeps the original.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_CreateAppInstanceUser.html
    """
    chime = ctx.client("chime-sdk-identity", region=_SERVICE_REGION)
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-userreplay-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))

    user_id = ctx.unique_name("member-")
    request = {
        "AppInstanceArn": instance_arn,
        "AppInstanceUserId": user_id,
        "Name": "Mary Major",
        "Metadata": "replayed-create",
        "ClientRequestToken": uuid.uuid4().hex,
    }
    first = chime.create_app_instance_user(**request)["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda u=first: chime.delete_app_instance_user(AppInstanceUserArn=u),
                             "NotFoundException"))
    assert first == f"{instance_arn}/user/{user_id}", (
        f"the user ARN is not the AppInstance ARN plus /user/<id>: {first!r}"
    )

    replay = chime.create_app_instance_user(**request)["AppInstanceUserArn"]
    assert replay == first, f"the replayed create returned another user ARN: {replay!r}"

    # Identical parameters under a new token name the same user too: no second user appears.
    retoken = chime.create_app_instance_user(**dict(request, ClientRequestToken=uuid.uuid4().hex))
    assert retoken["AppInstanceUserArn"] == first, (
        f"identical parameters under a new token returned {retoken['AppInstanceUserArn']!r}"
    )

    # The replayed token with a different Name is not a replay: the existing user is kept.
    code, message = _rejection(lambda: chime.create_app_instance_user(
        **dict(request, Name="Richard Roe")))
    assert (code, message) == (
        "ConflictException",
        "The provided ClientRequestToken is already associated with an existing resource.",
    ), f"the token replayed with another Name was answered with {code!r}: {message!r}"

    while True:
        listed = _user_arns(chime, instance_arn, deadline)
        if first in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the created user never listed; {len(listed)} user(s) listed")
        time.sleep(2)
    assert listed == [first], f"the AppInstance lists {len(listed)} user(s), expected exactly one"

    stored = chime.describe_app_instance_user(AppInstanceUserArn=first)["AppInstanceUser"]
    assert (stored.get("Name"), stored.get("Metadata")) == ("Mary Major", "replayed-create"), (
        f"the user holds Name {stored.get('Name')!r} and Metadata {stored.get('Metadata')!r}"
    )

    chime.delete_app_instance_user(AppInstanceUserArn=first)
    while True:  # the delete can take a moment to reach reads
        try:
            chime.describe_app_instance_user(AppInstanceUserArn=first)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("the deleted user was still describable at the deadline")
        time.sleep(2)
    assert gone == ("ForbiddenException", "You are not allowed to make this request."), (
        f"describing the deleted user was answered with {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
