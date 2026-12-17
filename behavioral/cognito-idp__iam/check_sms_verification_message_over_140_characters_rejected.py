"""sms-verification-message-over-140-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sms-verification-message-over-140-characters-rejected"
GROUP = "sms-delivery-path"
SERVICES = ["cognito-idp", "iam"]

_CODE_SLOT = "{####}"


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


def _verification_text(chars: int) -> str:
    """A template of ``chars`` characters: the code slot, then three-byte UTF-8 padding."""
    lead = f"{_CODE_SLOT} is your sign-up code "
    return lead + "検" * (chars - len(lead))


def _publisher_role(ctx, iam, external_id: str) -> str:
    """A role Cognito assumes with ``external_id`` to publish SMS through SNS."""
    name = ctx.unique_name("sim2real-xsvc-smsverify-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id,
                                           "aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="verify-sms", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="verify-sms"), "NoSuchEntity"))
    return arn


def _update(idp, pool_id: str, sms: dict, message: str):
    return idp.update_user_pool(UserPoolId=pool_id, SmsConfiguration=sms,
                                AutoVerifiedAttributes=["phone_number"],
                                SmsVerificationMessage=message)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A pool verifying phone numbers by SMS stores a 140-character verification message, code slot
    and multibyte text included; one character more is refused and the stored message stays.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-message-customizations.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-smsverify-")
    sms = {"SnsCallerArn": _publisher_role(ctx, iam, external_id), "ExternalId": external_id}

    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-smsverify-"),
                                   UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    fits = _verification_text(140)
    assert len(fits) == 140 and len(fits.encode("utf-8")) > 300, (
        f"the template at the limit is {len(fits)} characters, {len(fits.encode('utf-8'))} bytes"
    )
    # The new role's trust can trail IAM propagation when Cognito first assumes it.
    for attempt in range(10):
        try:
            _update(idp, pool_id, sms, fits)
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] not in ("InvalidSmsRoleTrustRelationshipException",
                                                       "InvalidSmsRoleAccessPolicyException")
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 12))
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["SmsVerificationMessage"] == fits, (
        f"the stored verification message has {len(pool.get('SmsVerificationMessage') or '')} "
        "characters, expected the 140 sent"
    )

    too_long = _verification_text(141)
    try:
        answer = _update(idp, pool_id, sms, too_long)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"UpdateUserPool accepted a 141-character SMS message: {answer!r}")
    expected = (
        f"1 validation error detected: Value '{too_long}' at 'smsVerificationMessage' failed to "
        "satisfy constraint: Member must have length less than or equal to 140"
    )
    assert got == ("InvalidParameterException", expected), (
        f"a 141-character SMS verification message answered {got!r}"
    )

    after = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert after["SmsVerificationMessage"] == fits, (
        f"after the refusal the stored message has {len(after.get('SmsVerificationMessage') or '')}"
        " characters, expected the 140-character one"
    )
    assert after["AutoVerifiedAttributes"] == ["phone_number"], (
        f"AutoVerifiedAttributes read back as {after.get('AutoVerifiedAttributes')!r}"
    )
    assert after["SmsConfiguration"]["SnsCallerArn"] == sms["SnsCallerArn"], (
        "the refused update changed the pool's SNS caller role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
