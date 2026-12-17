"""sms-path-switch-clears-the-other-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sms-path-switch-clears-the-other-configuration"
GROUP = "sms-delivery-path"
SERVICES = ["cognito-idp", "iam"]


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


def _sender_role(ctx, iam, label: str, action: str, external_id: str) -> str:
    """A role cognito-idp may assume with ``external_id``, allowed only ``action``; its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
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
    grant = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="send-sms", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-sms"), "NoSuchEntity"))
    return arn


def _while_role_propagates(call):
    """Run ``call``, waiting out only the trust probe of a role IAM has not yet propagated."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] not in ("InvalidSmsRoleTrustRelationshipException",
                                                       "InvalidSmsRoleAccessPolicyException")
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


def _sms_settings(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("SmsConfiguration") or {}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user pool holds one SMS path: setting End User Messaging direct clears the SNS caller, and
    setting SNS again (through the MFA configuration) clears the End User Messaging settings.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-sms-settings.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-smspath-")
    sns_role = _sender_role(ctx, iam, "smspath-sns", "sns:Publish", external_id)
    eums_role = _sender_role(ctx, iam, "smspath-eums", "sms-voice:SendTextMessage", external_id)
    sns_path = {"SnsCallerArn": sns_role, "ExternalId": external_id}
    eums_path = {"EumsSms": {"CallerArn": eums_role, "ExternalId": external_id,
                             "Region": ctx.region}}

    pool_name = ctx.unique_name("sim2real-xsvc-smspath-")
    pool_id = _while_role_propagates(lambda: idp.create_user_pool(
        PoolName=pool_name, SmsConfiguration=sns_path, UserPoolTags={"sim2real": CHECK},
    ))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    sns_stored = {**sns_path, "SnsRegion": ctx.region}
    created = _sms_settings(idp, pool_id)
    assert created == sns_stored, (
        f"after CreateUserPool on the SNS path the pool holds SMS keys {sorted(created)!r}, "
        f"expected exactly {sorted(sns_stored)!r} with this Region as SnsRegion"
    )

    _while_role_propagates(lambda: idp.update_user_pool(UserPoolId=pool_id,
                                                        SmsConfiguration=eums_path))
    switched = _sms_settings(idp, pool_id)
    assert "SnsCallerArn" not in switched and "SnsRegion" not in switched, (
        f"after UpdateUserPool set End User Messaging direct the SNS keys remain: {sorted(switched)!r}"
    )
    assert switched == eums_path, (
        f"the End User Messaging settings read back with keys {sorted(switched)!r} and "
        f"{sorted((switched.get('EumsSms') or {}))!r}, expected the role, external id and Region sent"
    )

    mfa = idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                       SmsMfaConfiguration={"SmsConfiguration": sns_path})
    assert mfa["SmsMfaConfiguration"]["SmsConfiguration"] == sns_stored, (
        f"SetUserPoolMfaConfig answered SMS keys "
        f"{sorted(mfa['SmsMfaConfiguration'].get('SmsConfiguration') or {})!r}"
    )
    back = _sms_settings(idp, pool_id)
    assert "EumsSms" not in back, (
        f"after SetUserPoolMfaConfig chose SNS the End User Messaging settings remain: {sorted(back)!r}"
    )
    assert back == sns_stored, (
        f"DescribeUserPool holds SMS keys {sorted(back)!r} after the switch back, "
        f"expected exactly {sorted(sns_stored)!r}"
    )
    assert back["SnsCallerArn"] == sns_role and back["ExternalId"] == external_id, (
        "the SNS path read back does not name the role and external id the check set"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
