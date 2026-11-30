"""cfn-user-pool-client-hash-under-declared-secret-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-user-pool-client-hash-under-declared-secret-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "cognito-idp"]

_OVER = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_TEMPLATE_SECRET = "templatesecretvalue1templatesecretvalue1tmpl"


def _not_found_ok(undo, *codes: str):
    """Run ``undo``; a ClientError other than ``codes`` propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _poll_over(cfn, stack_id: str, ceiling_s: float = 600.0) -> dict:
    """The stack once its status is terminal; raises after ``ceiling_s``."""
    halt = time.monotonic() + ceiling_s
    while True:
        snap = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if snap["StackStatus"] in _OVER:
            return snap
        if time.monotonic() > halt:
            raise AssertionError(f"stack sat in {snap['StackStatus']!r} over {ceiling_s}s")
        time.sleep(5)


def _retire(cfn, stack_id: str) -> None:
    """Delete the stack and insist on DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    snap = _poll_over(cfn, stack_id)
    if snap["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {snap['StackStatus']!r}")


def _sign(key: str, user: str, client_id: str) -> str:
    digest = hmac.new(key.encode(), (user + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


@tags(
    "axis:rejection", "cap:c2", "concern:deploy", "concern:data-plane",
    "concern:negative-classes", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A ClientSecret a UserPoolClient template declares is not the client's secret: a SECRET_HASH
    keyed with it is refused with NotAuthorizedException and issues no tokens, while the identical
    sign-in keyed with the Fn::GetAtt ClientSecret succeeds."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-upchash-")
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
                "UserPoolName": f"{stack}-pool",
                "UserPoolTier": "LITE",
                "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
                "UserPoolTags": {"sim2real": CHECK},
            }},
            "Backend": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
                "UserPoolId": {"Ref": "Pool"},
                "ClientName": f"{stack}-backend",
                "GenerateSecret": True,
                "ClientSecret": _TEMPLATE_SECRET,
                "ExplicitAuthFlows": ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
            }},
        },
        "Outputs": {
            "Pool": {"Value": {"Ref": "Pool"}},
            "Client": {"Value": {"Ref": "Backend"}},
            "Secret": {"Value": {"Fn::GetAtt": ["Backend", "ClientSecret"]}},
        },
    })
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _retire(cfn, sid))
    snap = _poll_over(cfn, stack_id)
    assert snap["StackStatus"] == "CREATE_COMPLETE", f"stack ended {snap['StackStatus']!r}"
    got_out = {o["OutputKey"]: o["OutputValue"] for o in snap.get("Outputs", [])}
    assert set(got_out) == {"Pool", "Client", "Secret"}, f"outputs were {sorted(got_out)!r}"
    pool_id, client_id = got_out["Pool"], got_out["Client"]

    user, pw = "john.doe", "Tt-" + ctx.unique_name("p")[-12:] + "-7Qz"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_not_found_ok(
        lambda p=pool_id: idp.admin_delete_user(UserPoolId=p, Username=user),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=pw, Permanent=True)

    def sign_in(key: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": pw,
                            "SECRET_HASH": _sign(key, user, client_id)},
        )

    try:
        leaked = sign_in(_TEMPLATE_SECRET)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(
            f"a hash keyed with the declared secret signed in: keys {sorted(leaked)!r}"
        )
    assert refusal == (
        "NotAuthorizedException", f"Unable to verify secret hash for client {client_id}"
    ), f"a hash keyed with the declared secret answered {refusal!r}"

    granted = sign_in(got_out["Secret"])
    tokens = granted.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), (
        f"the GetAtt secret did not sign in: response keys {sorted(granted)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, f"the issued access token belongs to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
