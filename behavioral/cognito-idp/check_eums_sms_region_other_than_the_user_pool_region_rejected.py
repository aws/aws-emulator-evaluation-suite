"""eums-sms-region-other-than-the-user-pool-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eums-sms-region-other-than-the-user-pool-region-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _caller_role(ctx, iam, external_id: str) -> str:
    """An SMS caller role for user pools, gated on ``external_id``; returns its ARN."""
    role_name = ctx.unique_name("sim2real-eumsreg-role-")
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
    iam.put_role_policy(RoleName=role_name, PolicyName="send-texts",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send-texts"),
        "NoSuchEntity"))
    return role_arn


def _after_trust_propagates(send):
    """``send()``, retried only while the pool cannot yet see the new role's trust policy."""
    for attempt in range(10):
        try:
            return send()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException"
                    or attempt == 9):
                raise
            time.sleep(min(1.5 * 2 ** attempt, 15))
    raise AssertionError("the trust retry loop ended without an answer")


def _pool_ids_named(idp, name: str) -> list[str]:
    ids = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        ids.extend(p["Id"] for p in page["UserPools"] if p["Name"] == name)
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EumsSms Region other than the one a pool stores when Region is omitted is refused with
    InvalidParameterException naming that Region, on UpdateUserPool (the stored Region is
    unchanged) and on CreateUserPool (no pool is made).

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_EumsSmsConfigurationType.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = ctx.unique_name("sim2real-eumsreg-ext-")
    role_arn = _caller_role(ctx, iam, external_id)
    bare = {"CallerArn": role_arn, "ExternalId": external_id}

    pool_id = _after_trust_propagates(lambda: idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-eumsreg-"),
        SmsConfiguration={"EumsSms": dict(bare)},
        UserPoolTags={"sim2real": CHECK},
    ))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool answered a pool id of {len(pool_id)} characters, not <region>_<alphanumerics>"
    )
    stored = (idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("SmsConfiguration")
              or {}).get("EumsSms") or {}
    allowed = stored.get("Region") or ""
    assert re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]", allowed), (
        f"a pool created without an EumsSms Region stores Region {allowed!r}, not a Region name"
    )
    own = {**bare, "Region": allowed}
    assert stored == own, f"the created pool stores EumsSms keys {sorted(stored)!r}"
    # A Region other than the stored one; only sent as a value, nothing is created there.
    elsewhere = "us-east-1" if allowed != "us-east-1" else "us-west-2"
    foreign = {**bare, "Region": elsewhere}
    expected = ("InvalidParameterException",
                f"Invalid eumsRegion. Allowed EUMS region for {ctx.region} is {allowed}")

    got = _refusal(lambda: idp.update_user_pool(
        UserPoolId=pool_id, SmsConfiguration={"EumsSms": foreign}))
    assert got == expected, f"UpdateUserPool with EumsSms Region {elsewhere!r} answered {got!r}"
    kept = (idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("SmsConfiguration")
            or {}).get("EumsSms")
    assert kept == own, (
        f"after the refused update EumsSms reads Region {(kept or {}).get('Region')!r} with keys "
        f"{sorted(kept or {})!r}, expected the configuration in {allowed!r} unchanged"
    )
    idp.update_user_pool(UserPoolId=pool_id, SmsConfiguration={"EumsSms": own},
                         SmsAuthenticationMessage="Sign-in code {####}")
    accepted = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert accepted.get("SmsAuthenticationMessage") == "Sign-in code {####}", (
        f"the same update naming the stored Region did not apply: SmsAuthenticationMessage reads "
        f"{accepted.get('SmsAuthenticationMessage')!r}"
    )

    refused_name = ctx.unique_name("sim2real-eumsreg-refused-")
    # A pool the target wrongly creates is removed by name.
    ctx.on_cleanup(lambda: [idp.delete_user_pool(UserPoolId=p)
                            for p in _pool_ids_named(idp, refused_name)])
    got = _refusal(lambda: idp.create_user_pool(
        PoolName=refused_name, SmsConfiguration={"EumsSms": foreign},
        UserPoolTags={"sim2real": CHECK}))
    assert got == expected, f"CreateUserPool with EumsSms Region {elsewhere!r} answered {got!r}"
    made = _pool_ids_named(idp, refused_name)
    assert made == [], f"the refused CreateUserPool left {len(made)} pool(s) with its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
