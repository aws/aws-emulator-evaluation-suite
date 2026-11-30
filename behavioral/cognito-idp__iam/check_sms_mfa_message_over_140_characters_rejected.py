"""sms-mfa-message-over-140-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sms-mfa-message-over-140-characters-rejected"
GROUP = "sms-mfa"
SERVICES = ["cognito-idp", "iam"]

_PLACEHOLDER = "{####}"


def _message(length: int) -> str:
    """An SMS MFA template of ``length`` characters, padded with two-byte UTF-8 characters."""
    head = f"Code {_PLACEHOLDER} "
    return head + "é" * (length - len(head))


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


def _sms_role(ctx, iam, external_id: str) -> str:
    """A role Cognito may assume with ``external_id`` to publish SMS; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-smsmfa-")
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
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    publish = {"Version": "2012-10-17",
               "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="publish-sms", PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="publish-sms"), "NoSuchEntity"))
    return arn


def _set_mfa(idp, pool_id: str, message: str, sms_config: dict):
    return idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SmsMfaConfiguration={"SmsAuthenticationMessage": message, "SmsConfiguration": sms_config},
    )


def _set_mfa_once_role_trusted(idp, pool_id: str, message: str, sms_config: dict):
    """SetUserPoolMfaConfig, retrying only while the new role's trust is still propagating."""
    for attempt in range(10):
        try:
            return _set_mfa(idp, pool_id, message, sms_config)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An SMS MFA message of 140 UTF-8 characters, multibyte ones included, is stored as sent with
    the IAM role Cognito assumes for SNS; one character more is refused and the 140 stays in place.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-message-customizations.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-ext-")
    role_arn = _sms_role(ctx, iam, external_id)
    sms_config = {"SnsCallerArn": role_arn, "ExternalId": external_id}

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-smsmfa-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    at_limit = _message(140)
    assert len(at_limit) == 140 and len(at_limit.encode("utf-8")) > 140, (
        f"the limit message has {len(at_limit)} characters and {len(at_limit.encode('utf-8'))} bytes"
    )
    accepted = _set_mfa_once_role_trusted(idp, pool_id, at_limit, sms_config)
    assert accepted["SmsMfaConfiguration"]["SmsAuthenticationMessage"] == at_limit, (
        f"SetUserPoolMfaConfig echoed {accepted['SmsMfaConfiguration'].get('SmsAuthenticationMessage')!r}"
    )

    over = _message(141)
    code, message = _refusal(lambda: _set_mfa(idp, pool_id, over, sms_config))
    expected = (
        f"1 validation error detected: Value '{over}' at "
        "'smsMfaConfiguration.smsAuthenticationMessage' failed to satisfy constraint: "
        "Member must have length less than or equal to 140"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"a 141-character SMS MFA message gave {code!r}: {message!r}"
    )

    stored = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert stored["MfaConfiguration"] == "OPTIONAL", (
        f"MfaConfiguration read back as {stored.get('MfaConfiguration')!r}"
    )
    sms = stored["SmsMfaConfiguration"]
    assert sms["SmsAuthenticationMessage"] == at_limit, (
        f"after the refused update the stored message has "
        f"{len(sms.get('SmsAuthenticationMessage') or '')} characters, expected the 140-character one"
    )
    assert sms["SmsConfiguration"]["SnsCallerArn"] == role_arn, (
        "the stored SnsCallerArn is not the role the check created"
    )
    assert sms["SmsConfiguration"]["ExternalId"] == external_id, (
        f"the stored ExternalId is {sms['SmsConfiguration'].get('ExternalId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
