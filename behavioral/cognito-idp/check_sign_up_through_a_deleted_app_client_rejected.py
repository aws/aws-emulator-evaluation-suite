"""sign-up-through-a-deleted-app-client-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-through-a-deleted-app-client-rejected"
GROUP = "sign-up"
SERVICES = ["cognito-idp"]

_PASSWORD = "Kx7-mesa-Ridge-41!"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _status(idp, pool_id, username):
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp through an app client deleted from its pool fails with ResourceNotFoundException naming
    the client and registers nobody, while the same sign-up through a live client of the pool succeeds.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-signup-gone-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    def new_client(label):
        cid = idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=ctx.unique_name(f"sim2real-{label}-")
        )["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(_guarded(
            lambda c=cid: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
            "ResourceNotFoundException",
        ))
        return cid

    doomed = new_client("doomed")
    early = "maple-early"
    idp.sign_up(ClientId=doomed, Username=early, Password=_PASSWORD)
    assert _status(idp, pool_id, early) == "UNCONFIRMED", (
        f"a sign-up through the live client left status {_status(idp, pool_id, early)!r}"
    )

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed)
    gone = _refusal(lambda: idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=doomed))
    assert gone[0] == "ResourceNotFoundException", f"describing the deleted client gave {gone!r}"

    late = "maple-late"
    got = _refusal(lambda: idp.sign_up(ClientId=doomed, Username=late, Password=_PASSWORD))
    assert got == ("ResourceNotFoundException", f"User pool client {doomed} does not exist."), (
        f"SignUp through the deleted client answered {got!r}"
    )
    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=late))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up still left a user behind: {absent!r}"
    )
    assert _status(idp, pool_id, early) == "UNCONFIRMED", "the earlier user changed when the client went"

    live = new_client("live")
    reply = idp.sign_up(ClientId=live, Username=late, Password=_PASSWORD)
    assert reply["UserConfirmed"] is False, f"the control sign-up reported {reply['UserConfirmed']!r}"
    stored = idp.admin_get_user(UserPoolId=pool_id, Username=late)
    sub = {a["Name"]: a["Value"] for a in stored["UserAttributes"]}.get("sub")
    assert (stored["UserStatus"], sub) == ("UNCONFIRMED", reply["UserSub"]), (
        f"the control sign-up stored status {stored['UserStatus']!r} with sub {sub!r}, "
        f"not UNCONFIRMED with the returned UserSub"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
