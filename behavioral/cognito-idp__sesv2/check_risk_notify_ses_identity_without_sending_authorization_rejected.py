"""risk-notify-ses-identity-without-sending-authorization-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "risk-notify-ses-identity-without-sending-authorization-rejected"
GROUP = "threat-protection-notify"
SERVICES = ["cognito-idp", "sesv2"]

_POLICY_NAME = "cognito-notify"
_UNAUTHORIZED = (
    "InvalidEmailRoleAccessPolicyException",
    "'cognito-idp.amazonaws.com' principal is not authorized to send emails from the configured "
    "'from email address'. Please review sending authorization policy on your Amazon SES identity",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sending_policy(ctx, identity_arn: str, pool_arn: str) -> str:
    """SES sending authorization for Cognito on behalf of ``pool_arn`` in this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["email.cognito-idp.amazonaws.com"]},
            "Action": ["SES:SendEmail", "SES:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnLike": {"aws:SourceArn": pool_arn}},
        }],
    })


def _refusal_converging(fn, wanted, budget_s: float) -> tuple[str, str]:
    """The refusal ``fn`` gives, re-read until ``wanted(got)`` holds or ``budget_s`` runs out,
    since an SES identity policy change becomes visible to Cognito eventually."""
    deadline = time.monotonic() + budget_s
    for _ in range(10):
        got = _refusal(fn)
        if wanted(got) or time.monotonic() > deadline:
            return got
        time.sleep(2.0)
    return got


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito sends takeover notifications from an SES identity only under that identity's sending
    authorization policy: without one, or with one for another user pool, the update is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    """
    idp = ctx.client("cognito-idp")
    ses = ctx.client("sesv2")

    domain = ctx.unique_name("sim2real-xsvc-sendauth-") + ".example.com"
    ses.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ses.delete_email_identity(EmailIdentity=domain),
                             "NotFoundException"))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{domain}"

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-sendauth-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    blocking = {"Actions": {"HighAction": {"Notify": False, "EventAction": "BLOCK"}}}
    idp.set_risk_configuration(UserPoolId=pool_id, AccountTakeoverRiskConfiguration=blocking)
    notifying = {
        "NotifyConfiguration": {"SourceArn": identity_arn, "From": f"security@{domain}"},
        "Actions": {"HighAction": {"Notify": True, "EventAction": "BLOCK"}},
    }

    def notify():
        return idp.set_risk_configuration(UserPoolId=pool_id,
                                          AccountTakeoverRiskConfiguration=notifying)

    got = _refusal(notify)
    assert got == _UNAUTHORIZED, f"an identity with no sending authorization policy gave {got!r}"

    unverified_head = (
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: arn:aws:ses:"
    )

    def unverified(got: tuple[str, str]) -> bool:
        """SES refused this check's own identity as unverified; the ARN sits between the ends."""
        code, message = got
        return (code == "CodeDeliveryFailureException" and message.startswith(unverified_head)
                and message.endswith(".example.com") and identity_arn in message)

    budget = max(5.0, min(40.0, ((ctx.time_left() or 150.0) - 30.0) / 3))

    # Authorized, Cognito goes on to SES, which refuses an identity whose domain is unverified.
    ses.create_email_identity_policy(
        EmailIdentity=domain, PolicyName=_POLICY_NAME,
        Policy=_sending_policy(ctx, identity_arn, pool_arn),
    )
    got = _refusal_converging(notify, unverified, budget)
    assert unverified(got), f"with this user pool authorized, the update gave {got!r}"

    other_pool_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{ctx.region}_absent0"
    ses.update_email_identity_policy(
        EmailIdentity=domain, PolicyName=_POLICY_NAME,
        Policy=_sending_policy(ctx, identity_arn, other_pool_arn),
    )
    got = _refusal_converging(notify, lambda g: g == _UNAUTHORIZED, budget)
    assert got == _UNAUTHORIZED, f"a policy authorizing only another user pool gave {got!r}"

    stored = idp.describe_risk_configuration(UserPoolId=pool_id)["RiskConfiguration"]
    assert stored["AccountTakeoverRiskConfiguration"] == blocking, (
        f"after the refused updates the stored takeover configuration is "
        f"{stored.get('AccountTakeoverRiskConfiguration')!r}"
    )

    ses.update_email_identity_policy(
        EmailIdentity=domain, PolicyName=_POLICY_NAME,
        Policy=_sending_policy(ctx, identity_arn, pool_arn),
    )
    policies = ses.get_email_identity_policies(EmailIdentity=domain)["Policies"]
    assert json.loads(policies[_POLICY_NAME])["Statement"][0]["Condition"]["ArnLike"] == {
        "aws:SourceArn": pool_arn
    }, f"the stored sending policy is {policies!r}"
    got = _refusal_converging(notify, unverified, budget)
    assert unverified(got), f"with this user pool authorized again, the update gave {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
