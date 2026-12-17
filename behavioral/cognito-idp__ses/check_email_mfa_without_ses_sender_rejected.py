"""email-mfa-without-ses-sender-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-mfa-without-ses-sender-rejected"
GROUP = "email"
SERVICES = ["cognito-idp", "ses"]

_EMAIL_MFA = {"Message": "Your sign-in code is {####}", "Subject": "Sign-in code"}
_LITE_REFUSED = (
    "FeatureUnavailableInTierException",
    "The following feature is not available for the LITE pricing tier configured: Email MFA",
)
_DEFAULT_SENDER_REFUSED = (
    "InvalidParameterException",
    "Cannot set EmailMfaConfiguration when user pool EmailConfiguration contains an "
    "EmailSendingAccount of COGNITO_DEFAULT. Update the value of EmailSendingAccount.",
)
_MFA_OFF_REFUSED = (
    "InvalidParameterException",
    "Invalid MFA configuration given, can't turn off MFA and configure an MFA together.",
)
_POLICY_REFUSED = ("InvalidEmailRoleAccessPolicyException", "Cognito is not allowed to use your email identity")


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
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {sorted(result)!r}")


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _mfa(idp, pool_id: str) -> dict:
    """The pool's MFA settings on a fresh read, without response metadata."""
    got = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    got.pop("ResponseMetadata", None)
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Email MFA needs a paid feature plan, MFA turned on and a pool that sends with its own SES
    identity: a Lite pool, MFA off and Cognito's default sender are each refused, and an SES
    identity that is not verified cannot become the sender, so the email factor stays unset.
    """
    idp = ctx.client("cognito-idp")
    ses = ctx.client("ses")

    pools = {}
    for tier in ("LITE", "ESSENTIALS"):
        pool_id = idp.create_user_pool(
            PoolName=ctx.unique_name(f"sim2real-xsvc-{tier.lower()}-"),
            UserPoolTier=tier,
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
            UserPoolTags={"sim2real": CHECK},
        )["UserPool"]["Id"]
        ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
            f"the {tier} pool id is not '<region>_<alnum>' (length {len(pool_id)})"
        )
        pools[tier] = pool_id
    lite, paid = pools["LITE"], pools["ESSENTIALS"]
    assert lite != paid, "the Lite and Essentials pools were given the same id"

    got = _refusal(lambda: idp.set_user_pool_mfa_config(
        UserPoolId=lite, MfaConfiguration="OPTIONAL", EmailMfaConfiguration=_EMAIL_MFA))
    assert got == _LITE_REFUSED, f"email MFA on a Lite pool was answered {got!r}"

    got = _refusal(lambda: idp.set_user_pool_mfa_config(
        UserPoolId=paid, MfaConfiguration="OPTIONAL", EmailMfaConfiguration=_EMAIL_MFA))
    assert got == _DEFAULT_SENDER_REFUSED, (
        f"email MFA on an Essentials pool with Cognito's default sender was answered {got!r}"
    )
    # A message template with MFA off is refused for that reason, ahead of the sender rule.
    got = _refusal(lambda: idp.set_user_pool_mfa_config(
        UserPoolId=paid, MfaConfiguration="OFF", EmailMfaConfiguration=_EMAIL_MFA))
    assert got == _MFA_OFF_REFUSED, f"an email MFA template with MFA off was answered {got!r}"
    read = _mfa(idp, paid)
    assert read == {"MfaConfiguration": "OFF"}, (
        f"after three refusals the Essentials pool's MFA reads {read!r}"
    )

    # Offer the pool an SES identity of this account, authorized for Cognito but unverified.
    address = f"success+{ctx.unique_name('sim2real-xsvc').lower()}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    ses.put_identity_policy(Identity=address, PolicyName="cognito-sender", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
            "Action": ["ses:SendEmail", "ses:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )
    with_identity = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}
    # The new identity policy reaches Cognito after a delay; wait until it is no longer the refusal.
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        got = _refusal(lambda: idp.update_user_pool(UserPoolId=paid, EmailConfiguration=with_identity))
        if got != _POLICY_REFUSED or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == unverified, f"an unverified SES identity as the pool's sender was answered {got!r}"
    status = ses.get_identity_verification_attributes(Identities=[address])["VerificationAttributes"]
    assert status.get(address) == {"VerificationStatus": "Pending"}, (
        f"SES reports the identity Cognito refused as {status.get(address)!r}"
    )
    sender = idp.describe_user_pool(UserPoolId=paid)["UserPool"]["EmailConfiguration"]
    assert sender.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in sender, (
        f"the refused sender change left {sender.get('EmailSendingAccount')!r}, "
        f"SourceArn present={'SourceArn' in sender}"
    )
    got = _refusal(lambda: idp.set_user_pool_mfa_config(
        UserPoolId=paid, MfaConfiguration="OPTIONAL", EmailMfaConfiguration=_EMAIL_MFA))
    assert got == _DEFAULT_SENDER_REFUSED, (
        f"email MFA after the refused sender change was answered {got!r}"
    )

    # Positive controls: the legal neighbour, an authenticator-app factor, is accepted on both tiers.
    totp = {"Enabled": True}
    for pool_id in (lite, paid):
        idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                     SoftwareTokenMfaConfiguration=totp)
        read = _mfa(idp, pool_id)
        assert read == {"SoftwareTokenMfaConfiguration": totp, "MfaConfiguration": "OPTIONAL"}, (
            f"after enabling the authenticator-app factor the pool's MFA reads {read!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
