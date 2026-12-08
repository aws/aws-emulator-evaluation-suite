"""usage-plan-tag-inherited-by-its-keys-scopes-a-tag-conditioned-delete-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-plan-tag-inherited-by-its-keys-scopes-a-tag-conditioned-delete-denied"
GROUP = "tag-authorization"
SERVICES = ["apigateway", "iam"]

_TAG_KEY = "owning-team"
_GRANTED = "ledger"
_OTHER = "billing"
_SETTLE_CODES = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_allowed(fn, attempts: int = 10):
    """Run ``fn`` until IAM has propagated the grant and the tag it is conditioned on."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLE_CODES or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _plan_key_ids(ag, plan_id):
    ids = set()
    for page in ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id):
        ids.update(item["id"] for item in page.get("items", []))
    return ids


def _plan_with_key(ctx, ag, team):
    """A usage plan tagged with ``team`` holding one fresh API key; returns (plan id, key id)."""
    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-xsvc-plan-"),
        tags={"sim2real": CHECK, _TAG_KEY: team},
    )["id"]
    ctx.on_cleanup(_teardown(lambda p=plan_id: ag.delete_usage_plan(usagePlanId=p),
                             "NotFoundException"))
    key_id = ag.create_api_key(
        name=ctx.unique_name("sim2real-xsvc-key-"), enabled=False, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
        "NotFoundException"))
    return plan_id, key_id


def _assumed_apigateway(ctx, policy):
    """An apigateway client signing as a fresh role holding only ``policy``, and its principal."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-upk-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="delete-keys", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delete-keys"), "NoSuchEntity"))
    session = "upk-session"
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"]
    )
    client = ctx.client("apigateway", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A usage plan key carries its usage plan's tags for aws:ResourceTag, so a tag-conditioned
    delete removes the key under the matching plan, is refused under another, and is admitted
    there once that plan is retagged to match.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-supported-resources.html
    """
    ag = ctx.client("apigateway")
    granted_plan, granted_key = _plan_with_key(ctx, ag, _GRANTED)
    other_plan, other_key = _plan_with_key(ctx, ag, _OTHER)

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "apigateway:DELETE",
            "Resource": f"arn:aws:apigateway:{ctx.region}::/usageplans/*/keys/*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": _GRANTED}},
        }],
    }
    scoped, principal = _assumed_apigateway(ctx, policy)

    _until_allowed(lambda: scoped.delete_usage_plan_key(usagePlanId=granted_plan, keyId=granted_key))
    remaining = _plan_key_ids(ag, granted_plan)
    assert granted_key not in remaining, (
        f"the key under the {_GRANTED!r} plan is still listed after its delete: {sorted(remaining)!r}"
    )

    got = _refusal(lambda: scoped.delete_usage_plan_key(usagePlanId=other_plan, keyId=other_key))
    resource = f"arn:aws:apigateway:{ctx.region}::/usageplans/{other_plan}/keys/{other_key}"
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: apigateway:DELETE on resource: "
        f"{resource} because no identity-based policy allows the apigateway:DELETE action",
    )
    assert got == expected, (
        f"deleting the key under the {_OTHER!r} plan: expected {expected!r}, got {got!r}"
    )
    still = _plan_key_ids(ag, other_plan)
    assert other_key in still, (
        f"the refused delete removed the key anyway; plan keys now {sorted(still)!r}"
    )

    plan_arn = f"arn:aws:apigateway:{ctx.region}::/usageplans/{other_plan}"
    ag.tag_resource(resourceArn=plan_arn, tags={_TAG_KEY: _GRANTED})
    _until_allowed(lambda: scoped.delete_usage_plan_key(usagePlanId=other_plan, keyId=other_key))
    after = _plan_key_ids(ag, other_plan)
    assert other_key not in after, (
        f"after retagging the plan to {_GRANTED!r} its key is still listed: {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
