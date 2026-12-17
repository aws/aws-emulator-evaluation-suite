"""update-user-pool-omitting-sms-configuration-keeps-the-sms-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-omitting-sms-configuration-keeps-the-sms-role"
GROUP = "sms-role-binding"
SERVICES = ["cognito-idp", "iam"]

_SUBJECT = "Confirm your sign-in address"
# A new role's trust and permission policies reach Cognito's validation after a short lag.
_PROPAGATION_CODES = (
    "InvalidSmsRoleTrustRelationshipException",
    "InvalidSmsRoleAccessPolicyException",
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


def _trust_for(external_id: str) -> str:
    """A trust policy letting Cognito assume the role only with ``external_id``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
        }],
    })


def _sms_role(ctx, iam, external_id: str) -> tuple[str, str]:
    """A role Cognito may assume with ``external_id`` and use to publish SMS; (name, arn)."""
    name = ctx.unique_name("sim2real-xsvc-smsbind-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust_for(external_id),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sms-publish",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="sms-publish"), "NoSuchEntity"
    ))
    return name, arn


def _while_role_propagates(call):
    """Run ``call``; retry only the SMS-role refusals a just-written IAM policy causes."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION_CODES or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refused_once_trust_lands(call) -> tuple[str, str]:
    """(code, message) of ``call`` once a changed trust policy refuses it; a success is retried."""
    delay = 2.0
    for _ in range(10):
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the request carrying the role was still accepted after its trust changed")


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An UpdateUserPool that leaves out SmsConfiguration keeps the pool's IAM SMS role and does not
    re-check it: once the role's trust no longer admits Cognito, an update carrying the role is
    refused while an update omitting it is applied and the stored role stays bound.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UpdateUserPool.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-sms-settings.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-xsvc-eid-")
    role_name, role_arn = _sms_role(ctx, iam, external_id)
    sms = {"SnsCallerArn": role_arn, "ExternalId": external_id}
    pool_tags = {"sim2real": CHECK}

    pool_id = _while_role_propagates(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-smsbind-pool-"),
        UserPoolTier="LITE",
        SmsConfiguration=sms,
        UserPoolTags=pool_tags,
    ))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    iam_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    def stored_sms() -> tuple:
        sms_cfg = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("SmsConfiguration") or {}
        return sms_cfg.get("SnsCallerArn") == iam_arn, sms_cfg.get("ExternalId")

    def update(subject: str, **extra):
        return idp.update_user_pool(
            UserPoolId=pool_id, UserPoolTier="LITE", EmailVerificationSubject=subject,
            UserPoolTags=pool_tags, **extra,
        )

    assert stored_sms() == (True, external_id), (
        f"after CreateUserPool the stored SMS role reads {stored_sms()!r}, expected (True, {external_id!r})"
    )

    update(_SUBJECT)
    after = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert after.get("EmailVerificationSubject") == _SUBJECT, (
        f"the update's own setting reads {after.get('EmailVerificationSubject')!r}, expected {_SUBJECT!r}"
    )
    assert stored_sms() == (True, external_id), (
        f"an update omitting SmsConfiguration left the SMS role as {stored_sms()!r}, "
        f"expected the IAM role with {external_id!r} kept"
    )

    iam.update_assume_role_policy(
        RoleName=role_name, PolicyDocument=_trust_for(ctx.unique_name("sim2real-xsvc-other-eid-"))
    )
    got = _refused_once_trust_lands(lambda: update(_SUBJECT, SmsConfiguration=sms))
    expected = (
        "InvalidSmsRoleTrustRelationshipException",
        "Role does not have a trust relationship allowing Cognito to assume the role",
    )
    assert got == expected, f"the update carrying the untrusted role answered {got!r}, expected {expected!r}"

    second = "Confirm your address again"
    update(second)
    final = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert final.get("EmailVerificationSubject") == second, (
        f"the update omitting the untrusted role was not applied: subject {final.get('EmailVerificationSubject')!r}"
    )
    assert stored_sms() == (True, external_id), (
        f"after the omitting update the SMS role reads {stored_sms()!r}, expected it kept unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
