"""new-password-answer-overwrites-a-set-required-attribute."""
from __future__ import annotations

import base64
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-answer-overwrites-a-set-required-attribute"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

ISSUED_SECRET = "Cobalt-Willow-46%reef"
PICKED_SECRET = "Saffron-Ledge-82&cove"
GIVEN_AT_CREATE = "Avery Example"
RENAMED_TO = "Jordan Example"


def _removal(undo, *gone_codes):
    """Run ``undo``; a code in ``gone_codes`` means the resource is already gone, anything else raises."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _payload(jwt):
    """The JSON payload of a compact JWT, read without verifying its signature."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _state(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user.get("UserAttributes", [])}
    return user["UserStatus"], attrs.get("name")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer carrying a new value for a required attribute the user already
    holds completes sign-in and stores that value, which the ID token and later sign-ins then carry.

    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-setattr-"),
        DeletionProtection="INACTIVE",
        Schema=[{"Name": "name", "AttributeDataType": "String", "Required": True, "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_removal(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"pool id {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-setattr-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), f"app client id {client_id!r}"

    holder = ctx.unique_name("setattr-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=holder, TemporaryPassword=ISSUED_SECRET,
                          MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "name", "Value": GIVEN_AT_CREATE}])
    ctx.on_cleanup(_removal(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=holder),
                            "UserNotFoundException", "ResourceNotFoundException"))
    before = _state(idp, pool_id, holder)
    assert before == ("FORCE_CHANGE_PASSWORD", GIVEN_AT_CREATE), f"the new user is {before!r}"

    opened = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                               AuthParameters={"USERNAME": holder, "PASSWORD": ISSUED_SECRET})
    assert opened.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary-password sign-in opened {opened.get('ChallengeName')!r}"
    )
    listed = json.loads(opened["ChallengeParameters"]["requiredAttributes"])
    assert listed == [], f"a user holding every required attribute was asked for {listed!r}"

    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=opened["Session"],
        ChallengeResponses={"USERNAME": holder, "NEW_PASSWORD": PICKED_SECRET,
                            "userAttributes.name": RENAMED_TO},
    )
    assert "ChallengeName" not in done, f"the answer led to {done.get('ChallengeName')!r}"
    issued = _payload(done["AuthenticationResult"]["IdToken"])
    assert issued.get("name") == RENAMED_TO, f"the issued ID token carries name {issued.get('name')!r}"

    after = _state(idp, pool_id, holder)
    assert after == ("CONFIRMED", RENAMED_TO), f"after the answer the user is {after!r}"
    again = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                              AuthParameters={"USERNAME": holder, "PASSWORD": PICKED_SECRET})
    assert "ChallengeName" not in again, f"the chosen password then opened {again.get('ChallengeName')!r}"
    later = _payload(again["AuthenticationResult"]["IdToken"])
    assert later.get("name") == RENAMED_TO, f"a later sign-in's ID token carries {later.get('name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
