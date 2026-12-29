"""acr-configuration-on-the-lite-tier-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acr-configuration-on-the-lite-tier-rejected"
GROUP = "acr-levels"
SERVICES = ["cognito-idp"]

_POOL_GONE = "ResourceNotFoundException"
_RENAMED = {"Level3": {"AcrValue": "urn:example:assurance:strong"}}


def _undo(call, *gone: str):
    """Cleanup that runs ``call`` and raises unless the error says the resource is already gone."""

    def run_it() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return run_it


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateUserPool refuses custom ACR level names on a Lite pool and leaves its default names,
    and the same names are accepted once the pool moves to the Essentials tier.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-sign-in-feature-plans.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-acrlite-"), UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), _POOL_GONE))

    try:
        answer = idp.update_user_pool(UserPoolId=pool, UserPoolTier="LITE", AcrConfiguration=_RENAMED)
    except ClientError as err:
        code, message = err.response["Error"]["Code"], err.response["Error"]["Message"]
    else:
        raise AssertionError(f"UpdateUserPool accepted ACR names on a Lite pool: {answer!r}")
    assert code == "FeatureUnavailableInTierException", f"Lite-tier ACR names refused with {code!r}"
    assert message == (
        "The following features need to be disabled for the LITE pricing tier configured: "
        "Step-Up Authentication"
    ), f"Lite-tier ACR names refusal message was {message!r}"
    after = idp.describe_user_pool(UserPoolId=pool)["UserPool"]
    assert after.get("UserPoolTier") == "LITE", f"tier after the refusal was {after.get('UserPoolTier')!r}"
    level3 = (after.get("AcrConfiguration") or {}).get("Level3")
    assert level3 == {"AcrValue": "urn:cognito:loa:3"}, f"Level3 after the refusal was {level3!r}"

    idp.update_user_pool(UserPoolId=pool, UserPoolTier="ESSENTIALS", AcrConfiguration=_RENAMED)
    moved = idp.describe_user_pool(UserPoolId=pool)["UserPool"]
    assert moved.get("UserPoolTier") == "ESSENTIALS", f"tier after the move was {moved.get('UserPoolTier')!r}"
    got = (moved.get("AcrConfiguration") or {}).get("Level3")
    assert got == _RENAMED["Level3"], f"Level3 on the Essentials pool was {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
