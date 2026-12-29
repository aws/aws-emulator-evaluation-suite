"""new-password-answer-omitting-a-required-attribute-rejected."""
from __future__ import annotations

import base64
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-answer-omitting-a-required-attribute-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

FIRST_SECRET = "Quarry-Lantern-73#fog"
CHOSEN_SECRET = "Meadow-Anvil-29$tide"
DISPLAY_NAME = "Rowan Example"


def _removal(undo, *gone_codes):
    """Run ``undo``; a code in ``gone_codes`` means the resource is already gone, anything else raises."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered with keys {sorted(answer)!r}")


def _claims(jwt):
    """The JSON payload of a compact JWT, decoded without verifying its signature."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _profile(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user.get("UserAttributes", [])}
    return user["UserStatus"], attrs


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer that leaves out a required attribute listed in requiredAttributes
    is refused and changes nothing; the answer that supplies it issues tokens carrying the attribute.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/how-to-create-user-accounts.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-reqattr-"),
        DeletionProtection="INACTIVE",
        Schema=[{"Name": "name", "AttributeDataType": "String", "Required": True, "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_removal(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"pool id {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-reqattr-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), f"app client id {client_id!r}"

    newcomer = ctx.unique_name("reqattr-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=newcomer, TemporaryPassword=FIRST_SECRET,
                          MessageAction="SUPPRESS")
    ctx.on_cleanup(_removal(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=newcomer),
                            "UserNotFoundException", "ResourceNotFoundException"))

    def first_sign_in():
        return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": newcomer, "PASSWORD": FIRST_SECRET})

    def answer(session, extra):
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session,
            ChallengeResponses={"USERNAME": newcomer, "NEW_PASSWORD": CHOSEN_SECRET, **extra},
        )

    opened = first_sign_in()
    assert opened.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary-password sign-in opened {opened.get('ChallengeName')!r}"
    )
    wanted = json.loads(opened["ChallengeParameters"]["requiredAttributes"])
    assert wanted == ["userAttributes.name"], f"requiredAttributes listed {wanted!r}"

    got = _refused(lambda: answer(opened["Session"], {}))
    assert got == ("InvalidParameterException", "Invalid attributes given, name is missing"), (
        f"an answer without the required name attribute gave {got!r}"
    )
    status, attrs = _profile(idp, pool_id, newcomer)
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {status!r}"
    assert "name" not in attrs, f"the refused answer stored name={attrs.get('name')!r}"

    reopened = first_sign_in()
    assert reopened.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the temporary password then opened {reopened.get('ChallengeName')!r}"
    )
    done = answer(reopened["Session"], {"userAttributes.name": DISPLAY_NAME})
    assert "ChallengeName" not in done, f"the complete answer led to {done.get('ChallengeName')!r}"
    tokens = done["AuthenticationResult"]
    claims = _claims(tokens["IdToken"])
    assert claims.get("name") == DISPLAY_NAME, f"the ID token's name claim is {claims.get('name')!r}"
    assert claims.get("cognito:username") == newcomer, (
        f"the ID token names {claims.get('cognito:username')!r}"
    )
    status, attrs = _profile(idp, pool_id, newcomer)
    assert status == "CONFIRMED", f"after the complete answer the user is {status!r}"
    assert attrs.get("name") == DISPLAY_NAME, f"the stored name is {attrs.get('name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
