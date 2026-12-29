"""eums-sms-region-omitted-reads-back-as-the-user-pool-region."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eums-sms-region-omitted-reads-back-as-the-user-pool-region"
GROUP = "sms-delivery-path"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _texting_role(ctx, iam, external_id: str) -> str:
    """A role the user pool assumes with ``external_id`` to send End User Messaging SMS."""
    role_name = ctx.unique_name("sim2real-eums-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
    }]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}",
                        role_arn), "CreateRole answered an ARN not naming this account's new role"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sms-voice:SendTextMessage", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="text-users",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="text-users"),
        "NoSuchEntity"))
    return role_arn


def _once_trust_is_visible(send):
    """``send()``, repeated while a new role's trust policy has not reached the user pool yet."""
    for attempt in range(10):
        try:
            return send()
        except ClientError as exc:
            pending = exc.response["Error"]["Code"] == "InvalidSmsRoleTrustRelationshipException"
            if not pending or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 15))
    raise AssertionError("the trust retry loop ended without an answer")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EumsSms configuration sent without Region reads back with the user pool's own Region,
    on CreateUserPool, on DescribeUserPool and again after an UpdateUserPool that omits it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_EumsSmsConfigurationType.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-eums-ext-")
    role_arn = _texting_role(ctx, iam, external_id)
    sent = {"CallerArn": role_arn, "ExternalId": external_id}

    created = _once_trust_is_visible(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-eums-"),
        SmsConfiguration={"EumsSms": dict(sent)},
        UserPoolTags={"sim2real": CHECK},
    ))["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool answered a pool id of {len(pool_id)} characters, not <region>_<alphanumerics>"
    )

    filled = {**sent, "Region": ctx.region}
    answered = (created.get("SmsConfiguration") or {}).get("EumsSms")
    assert answered == filled, (
        f"CreateUserPool answered EumsSms keys {sorted(answered or {})!r} with Region "
        f"{(answered or {}).get('Region')!r}, expected the pool's Region {ctx.region!r}"
    )
    described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("SmsConfiguration") or {}
    assert described == {"EumsSms": filled}, (
        f"DescribeUserPool holds SMS keys {sorted(described)!r} and EumsSms Region "
        f"{(described.get('EumsSms') or {}).get('Region')!r}, expected only EumsSms in {ctx.region!r}"
    )

    _once_trust_is_visible(lambda: idp.update_user_pool(
        UserPoolId=pool_id, SmsConfiguration={"EumsSms": dict(sent)},
        SmsVerificationMessage="Your sign-in code is {####}",
    ))
    after = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert (after.get("SmsConfiguration") or {}).get("EumsSms") == filled, (
        f"after an UpdateUserPool omitting Region the EumsSms Region reads "
        f"{((after.get('SmsConfiguration') or {}).get('EumsSms') or {}).get('Region')!r}, "
        f"expected {ctx.region!r}"
    )
    assert after.get("SmsVerificationMessage") == "Your sign-in code is {####}", (
        f"the update's SMS message reads {after.get('SmsVerificationMessage')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
