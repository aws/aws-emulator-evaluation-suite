"""get-user-attribute-verification-code-after-pool-deleted-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-attribute-verification-code-after-pool-deleted-not-found"
GROUP = "attribute-verification"
SERVICES = ["cognito-idp"]

_SECRET = "Wd2@sQf6!yLp8k"
_INBOX = "success@simulator.amazonses.com"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *absent: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unexpired access token stops working once its user pool is deleted:
    GetUserAttributeVerificationCode and GetUser answer that the pool does not exist.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUserAttributeVerificationCode.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-verifygone-pool-"),
        UserPoolTags={"sim2real": "verify-code-pool-gone"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="verifygone-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("verify-member-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=member,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _INBOX}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=_SECRET, Permanent=True)
    access = idp.initiate_auth(
        ClientId=app_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    def _request_code():
        return idp.get_user_attribute_verification_code(AccessToken=access, AttributeName="email")

    # Positive control: while the pool exists the token can request an email code.
    delivery = _request_code()["CodeDeliveryDetails"]
    assert (delivery["DeliveryMedium"], delivery["AttributeName"]) == ("EMAIL", "email"), (
        f"the code request was delivered as {delivery.get('DeliveryMedium')!r} for {delivery.get('AttributeName')!r}"
    )
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == member, f"GetUser before the delete returned user {me['Username']!r}"

    idp.delete_user_pool(UserPoolId=pool_id)
    gone = ("ResourceNotFoundException", "User pool <pool-id> does not exist.")

    def _masked(call) -> tuple[str, str]:
        """The refusal with this run's pool id replaced by a placeholder."""
        code, message = _refusal(call)
        return code, message.replace(pool_id, "<pool-id>")

    got = _masked(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert got == gone, f"DescribeUserPool on the deleted pool answered {got!r}"

    got = _masked(_request_code)
    assert got == gone, f"GetUserAttributeVerificationCode with the deleted pool's token answered {got!r}"

    got = _masked(lambda: idp.get_user(AccessToken=access))
    assert got == gone, f"GetUser with the deleted pool's token answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
