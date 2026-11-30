"""change-password-token-of-deleted-user-pool-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-token-of-deleted-user-pool-rejected"
GROUP = "passwords"
SERVICES = ["cognito-idp"]

_ORIGINAL = "Copper-Kettle-Rain3"
_ROTATED = "Silver-Birch-Lane8"
_NEXT = "Paper-Moon-River5"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied(fn):
    """(code, message) of the refusal ``fn`` meets; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted although a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangePassword with an access token whose user pool has since been deleted is refused with
    ResourceNotFoundException naming the pool, while the same token changed the password while the
    pool existed."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cpgone-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="password-owner",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = "rotating-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_ORIGINAL,
                                Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _ORIGINAL},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the token changes the password while its pool exists.
    idp.change_password(AccessToken=token, PreviousPassword=_ORIGINAL, ProposedPassword=_ROTATED)
    fresh = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _ROTATED},
    )["AuthenticationResult"]
    assert fresh.get("AccessToken"), f"the changed password did not sign in: {sorted(fresh)!r}"

    idp.delete_user_pool(UserPoolId=pool_id)
    gone = _denied(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert gone == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"the deleted pool should read as not found, got {gone!r}")

    got = _denied(lambda: idp.change_password(
        AccessToken=token, PreviousPassword=_ROTATED, ProposedPassword=_NEXT,
    ))
    assert got == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"ChangePassword with a token of a deleted pool should be refused as not found, got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
