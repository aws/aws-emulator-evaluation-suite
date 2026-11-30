"""admin-respond-to-auth-challenge-for-deleted-app-client-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-for-deleted-app-client-not-found"
GROUP = "auth-challenge"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(call, *codes):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED session opened through an app client cannot be answered once that
    client is deleted: AdminRespondToAuthChallenge refuses it with ResourceNotFoundException and
    the user stays unchanged, while a sibling client completes it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminRespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chal-client-"),
        Policies={"PasswordPolicy": {"MinimumLength": 10}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    clients = []
    for label in ("doomed", "kept"):
        cid = idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name(f"sim2real-chal-{label}-"),
            ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(_gone(
            lambda c=cid: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
            "ResourceNotFoundException",
        ))
        clients.append(cid)
    doomed, kept = clients

    username, temporary, chosen = "pending-change", "Basalt-Ferry-27", "Juniper-Beacon-63"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=temporary, Permanent=False)

    sessions = {}
    for cid in (doomed, kept):
        out = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=cid,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": temporary},
        )
        assert out.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
            f"the temporary password answered {out.get('ChallengeName')!r}"
        )
        sessions[cid] = out["Session"]

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed)
    got = _refusal(lambda: idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=doomed))
    assert got == ("ResourceNotFoundException", "User pool client does not exist."), (
        f"reading the deleted client gave {got!r}"
    )

    def answer(cid):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=cid,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=sessions[cid],
            ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": chosen},
        )

    got = _refusal(lambda: answer(doomed))
    assert got == ("ResourceNotFoundException", "Username/client id combination not found."), (
        f"answering the challenge through the deleted client gave {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {status!r}"

    def sign_in(password):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=kept,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )

    got = _refusal(lambda: sign_in(chosen))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"after the refused answer, signing in with the new password gave {got!r}"
    )
    still = sign_in(temporary).get("ChallengeName")
    assert still == "NEW_PASSWORD_REQUIRED", (
        f"after the refused answer, the temporary password answered {still!r}"
    )

    done = answer(kept)
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"the surviving client did not complete the challenge: {sorted(done)!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"after the surviving client's answer the user is {status!r}"
    signed = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=kept,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": chosen},
    )
    assert "AuthenticationResult" in signed, f"the chosen password did not sign in: {sorted(signed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
