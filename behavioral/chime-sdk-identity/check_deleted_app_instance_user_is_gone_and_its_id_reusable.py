"""deleted-app-instance-user-is-gone-and-its-id-reusable."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-app-instance-user-is-gone-and-its-id-reusable"
GROUP = "lifecycle"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only in us-east-1 and eu-central-1, so the check pins
# us-east-1 for every target instead of the run's Region.
_API_REGION = "us-east-1"
# The service answers a request on an identity that does not exist with this refusal.
_GONE = "You are not allowed to make this request."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _user_arns(chime, instance: str, budget_s: float, want_present: bool, user: str) -> set:
    """Page ListAppInstanceUsers until ``user`` is present (or absent); return the ARNs seen."""
    deadline = time.monotonic() + budget_s
    while True:
        arns, token = set(), None
        while True:
            kwargs = {"AppInstanceArn": instance, "MaxResults": 50}
            if token:
                kwargs["NextToken"] = token
            page = chime.list_app_instance_users(**kwargs)
            arns |= {u["AppInstanceUserArn"] for u in page["AppInstanceUsers"]}
            token = page.get("NextToken")
            if not token:
                break
        if (user in arns) == want_present:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListAppInstanceUsers never {'showed' if want_present else 'dropped'} the user"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteAppInstanceUser removes the user: describe and update then answer ForbiddenException,
    the list drops it while a sibling stays, and the same AppInstanceUserId can be created again.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_identity-chime_DeleteAppInstanceUser.html
    """
    chime = ctx.client("chime-sdk-identity", region=_API_REGION)
    instance = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-chime-userdel-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:chime:{_API_REGION}:{ctx.account}:app-instance/[0-9a-f-]{{36}}", instance
    ), "the AppInstanceArn does not name its partition, Region, account and a 36-character id"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(10.0, min(120.0, left - 120.0))

    user_id = "departing-member"
    user = chime.create_app_instance_user(
        AppInstanceArn=instance, AppInstanceUserId=user_id, Name="first life",
        Metadata="original", ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    user_live = [True]
    ctx.on_cleanup(_teardown(
        lambda u=user: user_live[0] and chime.delete_app_instance_user(AppInstanceUserArn=u),
        "NotFoundException"))
    sibling = chime.create_app_instance_user(
        AppInstanceArn=instance, AppInstanceUserId="staying-member", Name="sibling",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(
        lambda u=sibling: chime.delete_app_instance_user(AppInstanceUserArn=u),
        "NotFoundException"))
    assert user == f"{instance}/user/{user_id}", (
        f"AppInstanceUserArn {user!r} is not the AppInstance ARN followed by /user/<id>"
    )
    assert re.fullmatch(rf"{re.escape(instance)}/user/staying-member", sibling), (
        f"sibling AppInstanceUserArn {sibling!r} is not of the documented form"
    )
    listed = _user_arns(chime, instance, budget, True, user)
    assert sibling in listed, "the sibling user is missing from ListAppInstanceUsers"

    chime.delete_app_instance_user(AppInstanceUserArn=user)
    user_live[0] = False

    deadline = time.monotonic() + budget
    while True:  # wait until the delete is visible; a missing user reads as forbidden
        try:
            chime.describe_app_instance_user(AppInstanceUserArn=user)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ForbiddenException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted user still describes after the deletion window")
        time.sleep(2)
    described = _refusal(lambda: chime.describe_app_instance_user(AppInstanceUserArn=user))
    assert described == ("ForbiddenException", _GONE), (
        f"describe of the deleted user answered {described!r}"
    )
    updated = _refusal(lambda: chime.update_app_instance_user(
        AppInstanceUserArn=user, Name="ghost", Metadata="after-delete"))
    assert updated == ("ForbiddenException", _GONE), (
        f"update of the deleted user answered {updated!r}"
    )
    listed = _user_arns(chime, instance, budget, False, user)
    assert sibling in listed, "deleting one user dropped its sibling from ListAppInstanceUsers"

    reborn = chime.create_app_instance_user(
        AppInstanceArn=instance, AppInstanceUserId=user_id, Name="second life",
        Metadata="recreated", ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    user_live[0] = True
    assert reborn == user, "recreating the deleted AppInstanceUserId gave a different ARN"
    deadline = time.monotonic() + budget
    while True:  # the recreated user may reach reads a moment after the create returns
        try:
            again = chime.describe_app_instance_user(AppInstanceUserArn=reborn)["AppInstanceUser"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or time.monotonic() > deadline:
                raise
        time.sleep(1)
    assert (again["Name"], again["Metadata"]) == ("second life", "recreated"), (
        f"the recreated user describes as {(again['Name'], again['Metadata'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
