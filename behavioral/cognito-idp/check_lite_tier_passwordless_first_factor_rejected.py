"""lite-tier-passwordless-first-factor-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lite-tier-passwordless-first-factor-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

_FACTORS = ["PASSWORD", "EMAIL_OTP"]
_LITE_BLOCKER = "The following features need to be disabled for the LITE pricing tier configured: Passwordless Sign-In"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _pool_named(idp, name: str) -> list[str]:
    """Ids of every user pool called ``name``, read across all pages."""
    found, token = [], None
    while True:
        page = idp.list_user_pools(MaxResults=60, **({"NextToken": token} if token else {}))
        found += [p["Id"] for p in page["UserPools"] if p["Name"] == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """EMAIL_OTP in AllowedFirstAuthFactors is refused on a LITE pool: FeatureUnavailableInTierException
    on create, TierChangeNotAllowedException on a downgrade, while an ESSENTIALS pool keeps it, offers
    EMAIL_OTP in a USER_AUTH SELECT_CHALLENGE, and downgrades once passwordless sign-in is removed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    refused_name = ctx.unique_name("sim2real-lite-otp-")
    policies = {"SignInPolicy": {"AllowedFirstAuthFactors": list(_FACTORS)}}

    def create(name: str, tier: str) -> dict:
        return idp.create_user_pool(
            PoolName=name, UserPoolTier=tier, Policies=policies,
            AutoVerifiedAttributes=["email"], UserPoolTags={"sim2real": "lite-tier-passwordless"},
        )

    # Deletes the LITE pool should the create be accepted instead of refused.
    ctx.on_cleanup(lambda: [idp.delete_user_pool(UserPoolId=i) for i in _pool_named(idp, refused_name)])
    got = _refused(lambda: create(refused_name, "LITE"))
    assert got == ("FeatureUnavailableInTierException", _LITE_BLOCKER), (
        f"a LITE pool allowing EMAIL_OTP returned {got!r}"
    )

    pool_id = create(ctx.unique_name("sim2real-ess-otp-"), "ESSENTIALS")["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} does not carry the region prefix"
    assert _pool_named(idp, refused_name) == [], "the refused LITE create left a pool behind"

    got = _refused(lambda: idp.update_user_pool(
        UserPoolId=pool_id, UserPoolTier="LITE", Policies=policies, AutoVerifiedAttributes=["email"],
    ))
    assert got == ("TierChangeNotAllowedException", _LITE_BLOCKER), (
        f"downgrading a pool allowing EMAIL_OTP to LITE returned {got!r}"
    )
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    kept = (pool.get("UserPoolTier"), pool["Policies"]["SignInPolicy"]["AllowedFirstAuthFactors"])
    assert kept == ("ESSENTIALS", _FACTORS), f"after the refused downgrade the pool reads {kept!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="otp-choice-app", ExplicitAuthFlows=["ALLOW_USER_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"client id {client_id!r} is off the model pattern"
    member = ctx.unique_name("sim2real-otp-member-").lower()
    idp.admin_create_user(
        UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password="Ot5&" + secrets.token_hex(10), Permanent=True,
    )
    choice = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member})
    offered = choice.get("AvailableChallenges") or []
    assert choice.get("ChallengeName") == "SELECT_CHALLENGE" and "EMAIL_OTP" in offered, (
        f"USER_AUTH on the ESSENTIALS pool returned {choice.get('ChallengeName')!r} offering {offered!r}"
    )

    password_only = {"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}}
    idp.update_user_pool(
        UserPoolId=pool_id, UserPoolTier="ESSENTIALS", Policies=password_only, AutoVerifiedAttributes=["email"],
    )
    idp.update_user_pool(
        UserPoolId=pool_id, UserPoolTier="LITE", Policies=password_only, AutoVerifiedAttributes=["email"],
    )
    tier = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("UserPoolTier")
    assert tier == "LITE", f"with passwordless removed the downgrade left the pool on {tier!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
