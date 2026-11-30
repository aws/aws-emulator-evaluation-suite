"""cfn-user-pool-client-getatt-secret-signs-admin-password-auth."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-user-pool-client-getatt-secret-signs-admin-password-auth"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "cognito-idp"]

_STACK_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _guarded(undo, *gone_codes: str):
    """Wrap ``undo`` so only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _settle(cfn, stack: str, deadline_s: float = 600.0) -> dict:
    """Poll DescribeStacks until the stack reaches a terminal status, then return it."""
    end = time.monotonic() + deadline_s
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if desc["StackStatus"] in _STACK_DONE:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"stack still {desc['StackStatus']!r} after {deadline_s}s")
        time.sleep(5)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait until CloudFormation reports DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended in {final['StackStatus']!r}")


def _hash_for(secret: str, username: str, client_id: str) -> str:
    """The SECRET_HASH Cognito expects: base64 HMAC-SHA256 of username+client id under the secret."""
    mac = hmac.new(secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(mac).decode()


def _claims(jwt: str) -> dict:
    """Decode a JWT's payload segment without verifying it."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags(
    "axis:happy-path", "cap:c2", "concern:deploy", "concern:data-plane",
    "concern:representation", "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """The secret a template reads through Fn::GetAtt ClientSecret is the client's live secret: it
    signs an admin password sign-in whose ID token names the pool's GetAtt ProviderName as issuer,
    while a hash under any other secret is refused."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-upcsec-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {
                    "UserPoolName": f"{stack}-pool",
                    "UserPoolTier": "LITE",
                    "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
                    "UserPoolTags": {"sim2real": CHECK},
                },
            },
            "AppClient": {
                "Type": "AWS::Cognito::UserPoolClient",
                "Properties": {
                    "UserPoolId": {"Ref": "Pool"},
                    "ClientName": f"{stack}-client",
                    "GenerateSecret": True,
                    "ExplicitAuthFlows": [
                        "ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH",
                    ],
                },
            },
        },
        "Outputs": {
            "PoolId": {"Value": {"Ref": "Pool"}},
            "Issuer": {"Value": {"Fn::GetAtt": ["Pool", "ProviderName"]}},
            "AppClientId": {"Value": {"Ref": "AppClient"}},
            "AppClientSecret": {"Value": {"Fn::GetAtt": ["AppClient", "ClientSecret"]}},
        },
    }
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    final = _settle(cfn, stack_id)
    assert final["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {final['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    out = {o["OutputKey"]: o["OutputValue"] for o in final.get("Outputs", [])}
    assert set(out) == {"PoolId", "Issuer", "AppClientId", "AppClientSecret"}, (
        f"stack outputs were {sorted(out)!r}"
    )
    pool_id, client_id, secret = out["PoolId"], out["AppClientId"], out["AppClientSecret"]

    described = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    live_secret = described["UserPoolClient"].get("ClientSecret", "")
    assert live_secret, "DescribeUserPoolClient returned no ClientSecret for a GenerateSecret client"
    assert hmac.compare_digest(live_secret, secret), (
        f"Fn::GetAtt ClientSecret ({len(secret)} chars) differs from the described secret "
        f"({len(live_secret)} chars)"
    )

    username = "jane.doe"
    password = "Sim2real-Pw-" + ctx.unique_name("x")[-10:] + "!9a"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_guarded(
        lambda p=pool_id: idp.admin_delete_user(UserPoolId=p, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    # A secret that differs from the real one in its last character must not sign the request.
    other = secret[:-1] + ("A" if secret[-1] != "A" else "B")
    try:
        refused = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password,
                            "SECRET_HASH": _hash_for(other, username, client_id)},
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(
            f"a hash under a different secret was accepted: {sorted(refused)!r}"
        )
    assert got == ("NotAuthorizedException", f"Unable to verify secret hash for client {client_id}"), (
        f"a hash under a different secret answered {got!r}"
    )

    signed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password,
                        "SECRET_HASH": _hash_for(secret, username, client_id)},
    )
    result = signed.get("AuthenticationResult")
    assert result and result.get("IdToken"), (
        f"the GetAtt secret's hash did not sign in: response keys {sorted(signed)!r}"
    )
    claims = _claims(result["IdToken"])
    assert claims.get("iss") == "https://" + out["Issuer"], (
        f"ID token iss {claims.get('iss')!r} is not https:// plus GetAtt ProviderName "
        f"{out['Issuer']!r}"
    )
    assert claims.get("aud") == client_id, (
        "ID token aud does not name the stack's app client"
    )
    assert (claims.get("token_use"), claims.get("cognito:username")) == ("id", username), (
        f"ID token token_use/cognito:username were "
        f"{(claims.get('token_use'), claims.get('cognito:username'))!r}"
    )

    whoami = idp.get_user(AccessToken=result["AccessToken"])
    assert whoami["Username"] == username, f"GetUser answered username {whoami['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
