"""create-group-role-arn-non-numeric-account-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-role-arn-non-numeric-account-rejected"
GROUP = "group-role-validation"
SERVICES = ["cognito-idp"]

# The RoleArn grammar the API states for a group's role.
ARN_PATTERN = (
    r"arn:[\w+=/,.@-]+:[\w+=/,.@-]+:([\w+=/,.@-]*)?:[0-9]+:[\w+=/,.@-]+"
    r"(:[\w+=/,.@-]+)?(:[\w+=/,.@-]+)?"
)
SIGN_IN_SECRET = "Qv8!tLw3#Rz6pXe1"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but should have been refused: {got!r}")


def _gone_ok(undo, code: str):
    """A cleanup running ``undo``; only ``code`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateGroup refuses a RoleArn whose account segment is not numeric, and the group never
    exists; the same ARN with a numeric account is stored and reaches a member's ID token as
    cognito:preferred_role."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grparn-pat-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="role-claims",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-grp-role-")
    bad_arn = f"arn:aws:iam::acct{ctx.account}:role/{role_name}"
    good_arn = f"arn:aws:iam::{ctx.account}:role/{role_name}"

    got = _refusal(lambda: idp.create_group(UserPoolId=pool_id, GroupName="analysts",
                                            RoleArn=bad_arn))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{bad_arn}' at 'roleArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {ARN_PATTERN}",
    )
    assert got == want, f"a non-numeric account segment was refused with {got!r}, expected {want!r}"
    missing = _refusal(lambda: idp.get_group(UserPoolId=pool_id, GroupName="analysts"))
    assert missing == ("ResourceNotFoundException", "Group not found."), (
        f"GetGroup after the refused create answered {missing!r}, expected not found"
    )

    made = idp.create_group(UserPoolId=pool_id, GroupName="analysts", RoleArn=good_arn,
                            Precedence=3)["Group"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_group(UserPoolId=pool_id, GroupName="analysts"),
                            "ResourceNotFoundException"))
    assert made["RoleArn"] == good_arn, "CreateGroup echoed a RoleArn other than the one sent"

    username = ctx.unique_name("sim2real-grp-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                            "UserNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=SIGN_IN_SECRET,
                                Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName="analysts")

    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": SIGN_IN_SECRET},
    )["AuthenticationResult"]
    claims = _claims(result["IdToken"])
    assert claims.get("cognito:groups") == ["analysts"], (
        f"the ID token lists groups {claims.get('cognito:groups')!r}, expected ['analysts']"
    )
    assert claims.get("cognito:roles") == [good_arn], (
        f"the ID token carries {len(claims.get('cognito:roles') or [])} role(s), expected only "
        "the accepted group's RoleArn"
    )
    assert claims.get("cognito:preferred_role") == good_arn, (
        "the ID token's cognito:preferred_role is not the accepted group's RoleArn: "
        f"present={'cognito:preferred_role' in claims}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
