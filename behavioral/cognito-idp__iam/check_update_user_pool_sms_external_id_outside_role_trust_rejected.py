"""update-user-pool-sms-external-id-outside-role-trust-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-sms-external-id-outside-role-trust-rejected"
GROUP = "sms-role-binding"
SERVICES = ["cognito-idp", "iam"]

_TRUST_REFUSAL = (
    "InvalidSmsRoleTrustRelationshipException",
    "Role does not have a trust relationship allowing Cognito to assume the role",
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


def _trust(external_id: str) -> str:
    """Trust for the Cognito service principal, conditioned on one external id."""
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _remove_role(iam, name: str) -> None:
    """Inline policies first, then the role itself."""
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _until_trusted(call, *also: str):
    """Run ``call``, waiting out only the refusals a just-written IAM policy causes."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (_TRUST_REFUSAL[0], *also) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an acceptance fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update was accepted: {sorted(got)!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateUserPool refuses an SMS external id the IAM role's trust policy does not admit and keeps
    the stored one; after the trust policy admits that id, the same update is applied.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-sms-settings.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    trusted_eid = ctx.unique_name("sim2real-xsvc-eid-in-")
    foreign_eid = ctx.unique_name("sim2real-xsvc-eid-out-")

    role = ctx.unique_name("sim2real-xsvc-eidtrust-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust(trusted_eid),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="sns-publish",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
        }),
    )

    pool_tags = {"sim2real": CHECK}
    pool_id = _until_trusted(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-eidtrust-pool-"),
        UserPoolTier="LITE",
        SmsConfiguration={"SnsCallerArn": role_arn, "ExternalId": trusted_eid},
        UserPoolTags=pool_tags,
    ), "InvalidSmsRoleAccessPolicyException")["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))

    message = "Use {####} to finish signing in"

    def update_with_foreign_id():
        return idp.update_user_pool(
            UserPoolId=pool_id,
            UserPoolTier="LITE",
            SmsAuthenticationMessage=message,
            SmsConfiguration={"SnsCallerArn": role_arn, "ExternalId": foreign_eid},
            UserPoolTags=pool_tags,
        )

    def stored() -> tuple:
        pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        sms = pool.get("SmsConfiguration") or {}
        return sms.get("SnsCallerArn") == role_arn, sms.get("ExternalId"), pool.get("SmsAuthenticationMessage")

    before = stored()
    assert before[:2] == (True, trusted_eid), (
        f"after create the SMS role reads {before!r}, expected the role with {trusted_eid!r}"
    )

    got = _refusal(update_with_foreign_id)
    assert got == _TRUST_REFUSAL, (
        f"an external id outside the role's trust answered {got!r}, expected {_TRUST_REFUSAL!r}"
    )
    assert stored() == before, f"the refused update changed the pool to {stored()!r} from {before!r}"

    iam.update_assume_role_policy(RoleName=role, PolicyDocument=_trust(foreign_eid))
    _until_trusted(update_with_foreign_id)
    after = stored()
    assert after == (True, foreign_eid, message), (
        f"once the trust admitted the id, the same update left the pool as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
