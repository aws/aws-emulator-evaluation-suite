"""delete-user-attributes-token-of-deleted-app-client-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-attributes-token-of-deleted-app-client-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]

_PASSWORD = "Rk4#tWm8!qZs2v"


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only ``codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _attrs(idp, pool_id: str, username: str) -> dict:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}


def _access_token(idp, client_id: str, username: str) -> str:
    out = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    return out["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteUserAttributes refuses an access token whose app client was deleted with
    ResourceNotFoundException and leaves the attribute; a live client's token deletes it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrdel-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    doomed = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="doomed", ExplicitAuthFlows=flows
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed),
            "ResourceNotFoundException",
        )
    )
    survivor = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="survivor", ExplicitAuthFlows=flows
    )["UserPoolClient"]["ClientId"]

    username = "attr-holder"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "given_name", "Value": "Mira"},
            {"Name": "family_name", "Value": "Okafor"},
        ],
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    doomed_token = _access_token(idp, doomed, username)
    survivor_token = _access_token(idp, survivor, username)

    idp.delete_user_attributes(AccessToken=doomed_token, UserAttributeNames=["family_name"])
    after_control = _attrs(idp, pool_id, username)
    assert "family_name" not in after_control, (
        f"family_name survived a DeleteUserAttributes with a live client's token: {after_control!r}"
    )
    assert after_control.get("given_name") == "Mira", (
        f"given_name should be untouched by deleting family_name, got {after_control!r}"
    )

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed)

    got = _refusal(
        lambda: idp.delete_user_attributes(
            AccessToken=doomed_token, UserAttributeNames=["given_name"]
        )
    )
    want = ("ResourceNotFoundException", f"User pool client {doomed} does not exist.")
    assert got == want, f"expected {want!r} for a token of a deleted app client, got {got!r}"

    kept = _attrs(idp, pool_id, username)
    assert kept.get("given_name") == "Mira", (
        f"the refused DeleteUserAttributes still changed given_name: {kept!r}"
    )

    idp.delete_user_attributes(AccessToken=survivor_token, UserAttributeNames=["given_name"])
    final = _attrs(idp, pool_id, username)
    assert "given_name" not in final, (
        f"given_name survived the same call made with the surviving client's token: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
