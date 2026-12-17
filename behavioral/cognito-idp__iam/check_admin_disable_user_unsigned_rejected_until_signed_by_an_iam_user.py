"""admin-disable-user-unsigned-rejected-until-signed-by-an-iam-user."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-disable-user-unsigned-rejected-until-signed-by-an-iam-user"
GROUP = "request-signing"
SERVICES = ["cognito-idp", "iam"]

_PASSWORD = "Quill-Harbor-42!"
# A new access key or user policy is honoured by Cognito only after IAM propagates it.
_KEY_NOT_YET = ("UnrecognizedClientException", "AccessDeniedException")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _erase_iam_user(iam, name: str) -> None:
    """Delete the user's access keys and inline policies, then the user."""
    for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
        iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
    for policy in iam.list_user_policies(UserName=name)["PolicyNames"]:
        iam.delete_user_policy(UserName=name, PolicyName=policy)
    iam.delete_user(UserName=name)


def _once_key_works(call):
    """Run ``call`` signed with a new key, waiting out only its IAM propagation."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _KEY_NOT_YET or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an acceptance fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was served: {sorted(got)!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An unsigned AdminDisableUser is refused and the user keeps signing in through the public
    InitiateAuth, which needs no signature; the same request signed by a granted IAM user disables it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-public-server-side.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    anonymous = ctx.client("cognito-idp", config=Config(signature_version=UNSIGNED))

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-unsigned-pool-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-unsigned-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    member = ctx.unique_name("sim2real-xsvc-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=_PASSWORD, Permanent=True
    )

    operator = ctx.unique_name("sim2real-xsvc-operator-")
    iam.create_user(UserName=operator, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _erase_iam_user(iam, operator), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=operator,
        PolicyName="disable-pool-users",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["cognito-idp:AdminGetUser", "cognito-idp:AdminDisableUser"],
                "Resource": pool_arn,
            }],
        }),
    )
    key = iam.create_access_key(UserName=operator)["AccessKey"]
    signed = ctx.client("cognito-idp", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    def public_sign_in() -> str:
        tokens = anonymous.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": _PASSWORD},
        )["AuthenticationResult"]
        return anonymous.get_user(AccessToken=tokens["AccessToken"])["Username"]

    who = public_sign_in()
    assert who == member, f"an unsigned InitiateAuth and GetUser named {who!r}, expected the member"

    got = _refusal(lambda: anonymous.admin_disable_user(UserPoolId=pool_id, Username=member))
    expected = ("MissingAuthenticationTokenException", "Missing Authentication Token")
    assert got == expected, f"an unsigned AdminDisableUser answered {got!r}, expected {expected!r}"

    state = _once_key_works(lambda: signed.admin_get_user(UserPoolId=pool_id, Username=member))
    assert state["Enabled"] is True, f"after the unsigned refusal the member's Enabled is {state['Enabled']!r}"
    who = public_sign_in()
    assert who == member, f"after the unsigned refusal sign-in named {who!r}, expected the member"

    _once_key_works(lambda: signed.admin_disable_user(UserPoolId=pool_id, Username=member))
    state = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert state["Enabled"] is False, (
        f"after the IAM-signed AdminDisableUser the member's Enabled is {state['Enabled']!r}"
    )
    got = _refusal(lambda: anonymous.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": _PASSWORD},
    ))
    assert got == ("NotAuthorizedException", "User is disabled."), (
        f"sign-in by the disabled member answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
