"""service-prefixed-condition-key-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-prefixed-condition-key-grant-denied"
GROUP = "permissions"
SERVICES = ["autoscaling-plans", "iam"]

_ACTION = "autoscaling-plans:DescribeScalingPlans"
_KEY = "autoscaling-plans:ScalingPlanName"
_POLICY = "scaling-plan-reads"
# A new access key, and a new user policy, are refused for a short while after creation.
_KEY_LAG = frozenset({"InvalidClientTokenId", "UnrecognizedClientException",
                      "InvalidSignatureException"})


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _caller(ctx, iam, statements):
    """An IAM user holding only ``statements`` inline: its ARN and its signing credentials."""
    user = ctx.unique_name("sim2real-xsvc-aspk-")
    arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName=_POLICY), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    return arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


def _once_usable(call, lag=_KEY_LAG | {"AccessDeniedException"}):
    """``call()`` once the new key and its policy are honoured, backing off from 1 s."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in lag or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Scaling plans define no service condition keys: a grant conditioned on one never matches and
    DescribeScalingPlans is denied, while a grant on global keys (RequestedRegion, Null) allows it."""
    iam = ctx.client("iam")
    plan = ctx.unique_name("sim2real-xsvc-aspk-plan-")

    _, global_creds = _caller(ctx, iam, [{
        "Effect": "Allow", "Action": _ACTION, "Resource": "*",
        "Condition": {"StringEquals": {"aws:RequestedRegion": ctx.region},
                      "Null": {_KEY: "true"}},
    }])
    service_arn, service_creds = _caller(ctx, iam, [
        {"Effect": "Allow", "Action": _ACTION, "Resource": "*",
         "Condition": {"StringEquals": {_KEY: plan}}},
        {"Effect": "Allow", "Action": "autoscaling-plans:DescribeScalingPlanResources",
         "Resource": "*"},
    ])

    by_global = ctx.client("autoscaling-plans", creds=global_creds)
    seen = _once_usable(lambda: by_global.describe_scaling_plans(ScalingPlanNames=[plan]))
    assert seen["ScalingPlans"] == [], (
        f"the globally conditioned caller read {seen['ScalingPlans']!r} for a plan never created")

    by_service = ctx.client("autoscaling-plans", creds=service_creds)
    # The unconditioned statement proves this caller's key and policy are live before the denial.
    empty = _once_usable(lambda: by_service.describe_scaling_plan_resources(
        ScalingPlanName=plan, ScalingPlanVersion=1))
    assert empty["ScalingPlanResources"] == [], (
        f"an absent plan listed resources: {empty['ScalingPlanResources']!r}")

    got = _refusal(lambda: by_service.describe_scaling_plans(ScalingPlanNames=[plan]))
    assert got == ("AccessDeniedException", (
        f"User: {service_arn} is not authorized to perform: {_ACTION} because no "
        f"identity-based policy allows the {_ACTION} action")), (
        f"a grant conditioned on {_KEY} answered {got!r}")

    again = by_global.describe_scaling_plans(ScalingPlanNames=[plan])
    assert again["ScalingPlans"] == [], (
        f"the globally conditioned caller read {again['ScalingPlans']!r} after the denial")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
