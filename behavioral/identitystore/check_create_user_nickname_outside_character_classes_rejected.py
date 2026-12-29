"""create-user-nickname-outside-character-classes-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-nickname-outside-character-classes-rejected"
GROUP = "validation"
SERVICES = ["identitystore", "sso-admin"]

# The character classes AWS names in its refusal: format characters (Cf) are admitted beside
# letters, marks, symbols, numbers, punctuation, tab, newline, return, space, NBSP and U+3000.
_NICKNAME_PATTERN = r"[\p{L}\p{M}\p{S}\p{N}\p{P}\p{Cf}\t\n\r" + " \u00a0\u3000]+"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _own_identity_store(ctx):
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    for attempt in range(8):
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
            break
        except ClientError as exc:
            # An earlier instance of this account that is still deleting holds the one slot.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60)))
    while True:
        mine = [i for i in sso.list_instances()["Instances"] if i["InstanceArn"] == arn]
        if mine and mine[0].get("Status") == "ACTIVE" and mine[0].get("IdentityStoreId"):
            return mine[0]["IdentityStoreId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"own instance never became ACTIVE; last listing {mine!r}")
        time.sleep(2)


def _drop_instance(sso, arn):
    """Delete the instance and wait until it no longer lists or a read shows it deleting."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while True:
        mine = [i for i in sso.list_instances()["Instances"] if i["InstanceArn"] == arn]
        if not mine:
            return
        if time.monotonic() > deadline:
            if mine[0].get("Status") == "DELETE_IN_PROGRESS":
                return
            raise AssertionError(f"own instance still listed 40 s after delete: {mine!r}")
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
    "plane:control", "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateUser refuses a NickName holding an EM SPACE (a separator outside the allowed classes)
    and creates no user, while an IDEOGRAPHIC SPACE and a ZERO WIDTH JOINER are stored verbatim."""
    store_id = _own_identity_store(ctx)
    ids = ctx.client("identitystore")
    user_name = ctx.unique_name("sim2real-nick-")

    def create(nick):
        return ids.create_user(
            IdentityStoreId=store_id, UserName=user_name, DisplayName="Jane Doe",
            Name={"GivenName": "Jane", "FamilyName": "Doe"}, NickName=nick,
        )

    got = _refusal(lambda: create("Jane\u2003Doe"))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'nickName' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_NICKNAME_PATTERN}",
    )
    assert got == want, f"a NickName with U+2003 answered {got!r}, expected {want!r}"

    lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": user_name}}
    absent = _refusal(lambda: ids.get_user_id(IdentityStoreId=store_id, AlternateIdentifier=lookup))
    assert absent == ("ResourceNotFoundException", "USER not found."), (
        f"after the refusal, looking the user name up answered {absent!r}"
    )

    spaced = "Jane\u3000Doe"
    user_id = create(spaced)["UserId"]
    ctx.on_cleanup(_gone_ok(
        lambda u=user_id: ids.delete_user(IdentityStoreId=store_id, UserId=u),
        "ResourceNotFoundException",
    ))
    stored = ids.describe_user(IdentityStoreId=store_id, UserId=user_id).get("NickName")
    assert stored == spaced, f"NickName with U+3000 read back as {stored!r}, expected {spaced!r}"

    joined = "Jane\u200dDoe"
    ids.update_user(
        IdentityStoreId=store_id, UserId=user_id,
        Operations=[{"AttributePath": "nickName", "AttributeValue": joined}],
    )
    stored = ids.describe_user(IdentityStoreId=store_id, UserId=user_id).get("NickName")
    assert stored == joined, f"NickName with U+200D read back as {stored!r}, expected {joined!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
