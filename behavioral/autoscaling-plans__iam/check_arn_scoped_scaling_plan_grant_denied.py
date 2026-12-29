"""arn-scoped-scaling-plan-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "arn-scoped-scaling-plan-grant-denied"
GROUP = "permissions"
SERVICES = ["autoscaling-plans", "iam"]

_ACTION = "autoscaling-plans:DescribeScalingPlans"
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
    """An IAM user holding only ``statements`` inline: its name, ARN and signing credentials."""
    user = ctx.unique_name("sim2real-xsvc-aspr-")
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
    return user, arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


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
    """Scaling plans define no resource ARNs, so a DescribeScalingPlans grant naming a scaling-plan
    ARN pattern is denied; the same grant on Resource "*" allows the identical call."""
    iam = ctx.client("iam")
    plan = ctx.unique_name("sim2real-xsvc-aspr-plan-")

    def statements(resource):
        return [
            {"Effect": "Allow", "Action": "autoscaling-plans:DescribeScalingPlanResources",
             "Resource": "*"},
            {"Effect": "Allow", "Action": _ACTION, "Resource": resource},
        ]

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    scoped = f"arn:{partition}:autoscaling-plans:{ctx.region}:{ctx.account}:scalingplan/*"
    user, arn, creds = _caller(ctx, iam, statements(scoped))
    as_user = ctx.client("autoscaling-plans", creds=creds)
    # The unconditioned statement proves the caller's key and policy are live before the denial.
    listed = _once_usable(lambda: as_user.describe_scaling_plan_resources(
        ScalingPlanName=plan, ScalingPlanVersion=1))["ScalingPlanResources"]
    assert listed == [], f"an absent plan listed {len(listed)} resource(s)"

    got = _refusal(lambda: as_user.describe_scaling_plans(ScalingPlanNames=[plan]))
    assert got == ("AccessDeniedException", (
        f"User: {arn} is not authorized to perform: {_ACTION} because no "
        f"identity-based policy allows the {_ACTION} action")), (
        f"a grant scoped to a scaling-plan ARN pattern answered {got!r}")

    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements("*")}))
    seen = _once_usable(lambda: as_user.describe_scaling_plans(ScalingPlanNames=[plan]))
    assert seen["ScalingPlans"] == [], (
        f"with Resource \"*\" the read listed {seen['ScalingPlans']!r} for a plan never created")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
