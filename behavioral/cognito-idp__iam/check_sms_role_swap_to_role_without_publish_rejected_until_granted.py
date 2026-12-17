"""sms-role-swap-to-role-without-publish-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sms-role-swap-to-role-without-publish-rejected-until-granted"
GROUP = "sms-delivery-path"
SERVICES = ["cognito-idp", "iam"]

_NO_PUBLISH = "Role does not have permission to publish with SNS"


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
    """A role only cognito-idp may assume, presenting ``external_id``; (name, ARN), no policy yet."""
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
    return name, arn


def _grant_publish(ctx, iam, role_name: str) -> None:
    iam.put_role_policy(RoleName=role_name, PolicyName="sns-publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="sns-publish"),
        "NoSuchEntity"))


def _retrying(call, *transient: str):
    """``call()``, repeated with backoff only while it fails with one of ``transient`` codes."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


def _caller(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SmsConfiguration"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateUserPool swaps the pool's SNS caller role only to a role that may publish: a role
    without sns:Publish is refused and the old role stays, and the same swap succeeds once granted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-sms-settings.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-swap-")
    first_name, first_arn = _cognito_role(ctx, iam, "swap-first", external_id)
    _grant_publish(ctx, iam, first_name)
    second_name, second_arn = _cognito_role(ctx, iam, "swap-second", external_id)

    pool_id = _retrying(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-swap-"), UserPoolTags={"sim2real": CHECK},
        SmsConfiguration={"SnsCallerArn": first_arn, "ExternalId": external_id},
    ), "InvalidSmsRoleTrustRelationshipException",
        "InvalidSmsRoleAccessPolicyException")["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert _caller(idp, pool_id)["SnsCallerArn"] == first_arn, (
        "the pool does not name the first role as its SNS caller after CreateUserPool"
    )

    swap = {"SnsCallerArn": second_arn, "ExternalId": external_id}
    try:
        answer = _retrying(lambda: idp.update_user_pool(UserPoolId=pool_id, SmsConfiguration=swap),
                           "InvalidSmsRoleTrustRelationshipException")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"UpdateUserPool accepted a caller role with no sns:Publish: {answer!r}")
    assert got == ("InvalidSmsRoleAccessPolicyException", _NO_PUBLISH), (
        f"swapping to a role with no sns:Publish answered {got!r}"
    )
    kept = _caller(idp, pool_id)
    assert kept["SnsCallerArn"] == first_arn and kept["ExternalId"] == external_id, (
        "after the refused swap the pool no longer names the first role and its external id"
    )

    _grant_publish(ctx, iam, second_name)
    _retrying(lambda: idp.update_user_pool(UserPoolId=pool_id, SmsConfiguration=swap),
              "InvalidSmsRoleTrustRelationshipException", "InvalidSmsRoleAccessPolicyException")
    swapped = _caller(idp, pool_id)
    assert swapped["SnsCallerArn"] == second_arn, (
        "after the identical swap with sns:Publish granted the pool does not name the second role"
    )
    assert swapped["ExternalId"] == external_id and swapped["SnsRegion"] == ctx.region, (
        f"the swapped SMS settings hold ExternalId of matching={swapped.get('ExternalId') == external_id!r}"
        f" and SnsRegion {swapped.get('SnsRegion')!r}, expected {ctx.region!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
