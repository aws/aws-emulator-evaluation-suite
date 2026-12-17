"""update-user-pool-sms-role-without-sns-publish-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-sms-role-without-sns-publish-rejected"
GROUP = "sms-role-binding"
SERVICES = ["cognito-idp", "iam"]

_PUBLISH = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
})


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


def _cognito_role(ctx, iam, label: str, external_id: str) -> tuple[str, str]:
    """A role whose trust admits Cognito with ``external_id`` and which holds no permissions yet."""
    name = ctx.unique_name(f"sim2real-xsvc-snspub-{label}-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "cognito-idp.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    return name, arn


def _drop_role(iam, name: str) -> None:
    """Delete the role's inline policies, then the role; registered before the pool that uses it."""
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _grant_publish(iam, role_name: str) -> None:
    iam.put_role_policy(RoleName=role_name, PolicyName="publish-sms", PolicyDocument=_PUBLISH)


def _retrying(call, *codes: str):
    """Run ``call``, retrying only ``codes`` (a just-written IAM policy not yet visible)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal_past(call, transient: str) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` settles on once ``transient`` stops; success fails."""
    delay = 2.0
    for attempt in range(10):
        try:
            got = call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != transient or attempt == 9:
                return err["Code"], err["Message"]
        else:
            raise AssertionError(f"expected a refusal, the update was accepted: {sorted(got)!r}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateUserPool refuses to move a pool's SMS sending onto an IAM role that grants no
    sns:Publish and keeps the old role and settings; once IAM grants it, the same update binds it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-sms-settings.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    trust_wait = "InvalidSmsRoleTrustRelationshipException"
    grant_wait = "InvalidSmsRoleAccessPolicyException"

    first_eid = ctx.unique_name("sim2real-xsvc-eid-a-")
    first_name, first_arn = _cognito_role(ctx, iam, "a", first_eid)
    _grant_publish(iam, first_name)
    second_eid = ctx.unique_name("sim2real-xsvc-eid-b-")
    second_name, second_arn = _cognito_role(ctx, iam, "b", second_eid)

    pool_tags = {"sim2real": CHECK}
    pool_id = _retrying(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-snspub-pool-"),
        UserPoolTier="LITE",
        SmsConfiguration={"SnsCallerArn": first_arn, "ExternalId": first_eid},
        UserPoolTags=pool_tags,
    ), trust_wait, grant_wait)["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))

    def update_to_second():
        return idp.update_user_pool(
            UserPoolId=pool_id,
            UserPoolTier="LITE",
            SmsVerificationMessage="Your sign-in code is {####}",
            SmsConfiguration={"SnsCallerArn": second_arn, "ExternalId": second_eid},
            UserPoolTags=pool_tags,
        )

    def stored() -> tuple:
        pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        sms = pool.get("SmsConfiguration") or {}
        role = {first_arn: "first", second_arn: "second"}.get(sms.get("SnsCallerArn"), "other")
        return role, sms.get("ExternalId"), pool.get("SmsVerificationMessage")

    before = stored()
    assert before[:2] == ("first", first_eid), (
        f"the pool's SMS role after create reads {before!r}, expected the first role and its id"
    )

    # The new role's trust may not be visible to Cognito yet; that refusal is not the one graded.
    got = _refusal_past(update_to_second, trust_wait)
    expected = ("InvalidSmsRoleAccessPolicyException", "Role does not have permission to publish with SNS")
    assert got == expected, f"the update to a role without sns:Publish answered {got!r}, expected {expected!r}"
    assert stored() == before, (
        f"the refused update changed the pool to {stored()!r}; before it read {before!r}"
    )

    _grant_publish(iam, second_name)
    _retrying(update_to_second, grant_wait)
    after = stored()
    assert after == ("second", second_eid, "Your sign-in code is {####}"), (
        f"after IAM granted sns:Publish the same update left the pool as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
