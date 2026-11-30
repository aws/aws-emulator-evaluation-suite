"""risk-notify-source-arn-outside-ses-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "risk-notify-source-arn-outside-ses-rejected"
GROUP = "threat-protection-notify"
SERVICES = ["cognito-idp", "sesv2"]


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


def _takeover(notify: dict | None) -> dict:
    """An account-takeover configuration that blocks high risk, notifying through ``notify``."""
    cfg = {"Actions": {"HighAction": {"Notify": notify is not None, "EventAction": "BLOCK"}}}
    if notify is not None:
        cfg["NotifyConfiguration"] = notify
    return cfg


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Account-takeover notification email names its sender by an SES identity ARN: an ARN of
    another service in the same account is refused and leaves the stored risk configuration as it was.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-adaptive-authentication.html
    """
    idp = ctx.client("cognito-idp")
    ses = ctx.client("sesv2")

    domain = ctx.unique_name("sim2real-xsvc-notify-") + ".example.com"
    ses.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ses.delete_email_identity(EmailIdentity=domain),
                             "NotFoundException"))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{domain}"

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-notify-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    control = idp.set_risk_configuration(UserPoolId=pool_id,
                                         AccountTakeoverRiskConfiguration=_takeover(None))
    assert control["RiskConfiguration"]["AccountTakeoverRiskConfiguration"] == _takeover(None), (
        f"the control configuration came back as {control['RiskConfiguration']!r}"
    )

    for foreign_arn in (pool_arn, f"arn:aws:sns:{ctx.region}:{ctx.account}:{domain.split('.')[0]}"):
        notify = {"SourceArn": foreign_arn, "From": f"security@{domain}"}
        got = _refusal(lambda n=notify: idp.set_risk_configuration(
            UserPoolId=pool_id, AccountTakeoverRiskConfiguration=_takeover(n)))
        assert got == ("NotAuthorizedException", "Email arn does not belong to your account."), (
            f"a notify SourceArn of service {foreign_arn.split(':')[2]!r} gave {got!r}"
        )

    stored = idp.describe_risk_configuration(UserPoolId=pool_id)["RiskConfiguration"]
    assert stored["AccountTakeoverRiskConfiguration"] == _takeover(None), (
        f"after the refused updates the stored takeover configuration is "
        f"{stored.get('AccountTakeoverRiskConfiguration')!r}"
    )

    # The legal neighbour, an SES identity ARN of this account, passes the ARN check and is next
    # held to the identity's sending authorization, which this identity does not grant.
    neighbour = {"SourceArn": identity_arn, "From": f"security@{domain}"}
    got = _refusal(lambda: idp.set_risk_configuration(
        UserPoolId=pool_id, AccountTakeoverRiskConfiguration=_takeover(neighbour)))
    assert got == (
        "InvalidEmailRoleAccessPolicyException",
        "'cognito-idp.amazonaws.com' principal is not authorized to send emails from the configured "
        "'from email address'. Please review sending authorization policy on your Amazon SES identity",
    ), f"an SES identity ARN without a sending authorization policy gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
