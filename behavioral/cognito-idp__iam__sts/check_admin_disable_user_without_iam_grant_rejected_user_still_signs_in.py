"""admin-disable-user-without-iam-grant-rejected-user-still-signs-in."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-disable-user-without-iam-grant-rejected-user-still-signs-in"
GROUP = "iam-authorization"
SERVICES = ["cognito-idp", "iam", "sts"]

_SESSION = "sim2real-user-support"
_PASSWORD = "Quartz-Lantern-58!"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _retry_denied(fn, denied: str):
    """Call ``fn``, retrying ``denied`` only while IAM propagates a new trust or grant."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied or attempt == 9:
                raise
        time.sleep(min(2**attempt, 15))
    raise AssertionError("unreachable")


def _grant(actions: list[str], pool_arn: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": pool_arn}],
        }
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AdminDisableUser is authorized by IAM: a session whose role lacks the action is refused and
    the user keeps signing in; once the role grants it, the user is disabled and sign-in is refused.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-disable-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sign-in",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    username = "support-target"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    role_name = ctx.unique_name("sim2real-xsvc-support-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_name = "user-support"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=_grant(["cognito-idp:AdminGetUser"], pool_arn),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"
        )
    )

    creds = _retry_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AccessDenied",
    )
    support = ctx.client(
        "cognito-idp",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    # A just-issued session token can be unrecognised for a moment before the grant is evaluated.
    seen = _retry_denied(
        lambda: _retry_denied(
            lambda: support.admin_get_user(UserPoolId=pool_id, Username=username),
            "AccessDeniedException",
        ),
        "UnrecognizedClientException",
    )
    assert seen["Enabled"] is True, f"a new user reads Enabled={seen['Enabled']!r} through the role"

    code, message = _refusal(lambda: support.admin_disable_user(UserPoolId=pool_id, Username=username))
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    expected = (
        f"User: {caller} is not authorized to perform: cognito-idp:AdminDisableUser on resource: "
        f"{pool_arn} because no identity-based policy allows the cognito-idp:AdminDisableUser action"
    )
    assert code == "AccessDeniedException", f"AdminDisableUser without the grant answered {code!r}"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    still = idp.admin_get_user(UserPoolId=pool_id, Username=username)["Enabled"]
    assert still is True, f"after the refused disable the user reads Enabled={still!r}"
    tokens = sign_in().get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), f"the user could not sign in after the refused disable: {tokens!r}"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=_grant(["cognito-idp:AdminGetUser", "cognito-idp:AdminDisableUser"], pool_arn),
    )
    _retry_denied(
        lambda: support.admin_disable_user(UserPoolId=pool_id, Username=username),
        "AccessDeniedException",
    )
    disabled = support.admin_get_user(UserPoolId=pool_id, Username=username)["Enabled"]
    assert disabled is False, f"after the granted disable the user reads Enabled={disabled!r}"
    code, message = _refusal(sign_in)
    assert code == "NotAuthorizedException", f"sign-in of the disabled user answered {code!r}"
    assert message == "User is disabled.", f"disabled sign-in message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
