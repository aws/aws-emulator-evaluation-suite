"""essentials-threat-protection-rejected-while-lite-accepts-it-and-update-keeps-tier."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'essentials-threat-protection-rejected-while-lite-accepts-it-and-update-keeps-tier'
GROUP = 'feature-plan'
SERVICES = ['cognito-idp']

_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")
_TEMPLATE = {
    "DefaultEmailOption": "CONFIRM_WITH_CODE",
    "EmailSubject": "Your sign-up code",
    "EmailMessage": "Enter {####} to finish signing up.",
}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_pool(ctx, idp, prefix: str, **extra) -> str:
    name = ctx.unique_name(prefix)
    pool = idp.create_user_pool(PoolName=name, UserPoolTags={"sim2real": CHECK}, **extra)["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    assert _POOL_ID.match(pool_id), f"CreateUserPool returned an Id of unexpected shape: {pool_id!r}"
    return pool_id


def _plan(idp, pool_id: str) -> tuple:
    """(tier, threat-protection mode, email verification message) as DescribeUserPool reports them."""
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    mode = pool.get("UserPoolAddOns", {}).get("AdvancedSecurityMode", "OFF")
    message = pool.get("VerificationMessageTemplate", {}).get("EmailMessage")
    return pool.get("UserPoolTier"), mode, message


def _delete_and_prove_gone(idp, pool_id: str) -> None:
    idp.delete_user_pool(UserPoolId=pool_id)
    code, message = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert code == "ResourceNotFoundException", f"the deleted pool still answers DescribeUserPool: {code!r}"
    # The template is static around the pool id, which is masked.
    assert message.startswith("User pool ") and message.endswith(" does not exist."), (
        f"DescribeUserPool of a deleted pool answered {message!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateUserPool omitting UserPoolTier keeps a PLUS or ESSENTIALS pool on its plan; ESSENTIALS
    refuses threat protection with FeatureUnavailableInTierException, while LITE accepts AUDIT and
    ENFORCED at create and update and reports them back.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-sign-in-feature-plans.html
    """
    idp = ctx.client("cognito-idp")

    plus = _create_pool(ctx, idp, "sim2real-behav-plan-plus-", UserPoolTier="PLUS")
    assert _plan(idp, plus) == ("PLUS", "OFF", None), f"new PLUS pool reads {_plan(idp, plus)!r}"
    idp.update_user_pool(UserPoolId=plus, VerificationMessageTemplate=_TEMPLATE)
    got = _plan(idp, plus)
    assert got == ("PLUS", "OFF", _TEMPLATE["EmailMessage"]), (
        f"after an update without UserPoolTier the PLUS pool reads {got!r}"
    )
    # The plan is billed per active user: the pool holds none and goes at once.
    _delete_and_prove_gone(idp, plus)

    ess = _create_pool(ctx, idp, "sim2real-behav-plan-ess-", UserPoolTier="ESSENTIALS")
    idp.update_user_pool(UserPoolId=ess, VerificationMessageTemplate=_TEMPLATE)
    got = _plan(idp, ess)
    assert got == ("ESSENTIALS", "OFF", _TEMPLATE["EmailMessage"]), (
        f"after an update without UserPoolTier the ESSENTIALS pool reads {got!r}"
    )
    refused = _refusal(lambda: idp.update_user_pool(
        UserPoolId=ess, UserPoolTier="ESSENTIALS", UserPoolAddOns={"AdvancedSecurityMode": "ENFORCED"},
    ))
    assert refused == (
        "FeatureUnavailableInTierException",
        "The following features need to be disabled for the ESSENTIALS pricing tier configured: "
        "Threat Protection",
    ), f"ESSENTIALS with ENFORCED answered {refused!r}"
    got = _plan(idp, ess)
    assert got == ("ESSENTIALS", "OFF", _TEMPLATE["EmailMessage"]), (
        f"the refused update changed the pool: it reads {got!r}"
    )
    # The same request naming LITE instead of ESSENTIALS is accepted on the same pool.
    idp.update_user_pool(
        UserPoolId=ess, UserPoolTier="LITE", UserPoolAddOns={"AdvancedSecurityMode": "ENFORCED"},
    )
    got = _plan(idp, ess)
    assert got[:2] == ("LITE", "ENFORCED"), f"after moving to LITE with ENFORCED the pool reads {got!r}"
    _delete_and_prove_gone(idp, ess)

    for created, updated in (("AUDIT", "ENFORCED"), ("ENFORCED", "AUDIT")):
        lite = _create_pool(
            ctx, idp, f"sim2real-behav-plan-lite-{created.lower()}-", UserPoolTier="LITE",
            UserPoolAddOns={"AdvancedSecurityMode": created},
        )
        got = _plan(idp, lite)
        assert got[:2] == ("LITE", created), f"CreateUserPool LITE with {created} reads {got!r}"
        idp.update_user_pool(
            UserPoolId=lite, UserPoolTier="LITE", UserPoolAddOns={"AdvancedSecurityMode": updated},
        )
        got = _plan(idp, lite)
        assert got[:2] == ("LITE", updated), f"UpdateUserPool LITE with {updated} reads {got!r}"
        _delete_and_prove_gone(idp, lite)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
