"""asp-rejected-delete-is-recorded-with-caller-identity."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asp-rejected-delete-is-recorded-with-caller-identity"
GROUP = "audit-trail"
SERVICES = ["autoscaling-plans", "cloudtrail"]

# CloudTrail delivers a management event about 5 minutes after the call on average, with no
# documented bound; this ceiling is cut short by the check's own remaining budget.
_DELIVERY_CEILING_S = 1200.0
_POLL_S = 2.0


def _budget(ctx, default=1500.0):
    left = ctx.time_left()
    return default if left is None else left


def _status_of(asp, plan):
    plans = asp.describe_scaling_plans(ScalingPlanNames=[plan])["ScalingPlans"]
    return plans[0]["StatusCode"] if plans else None


def _await(ctx, asp, plan, want, bad):
    deadline = time.monotonic() + max(5.0, min(300.0, _budget(ctx) - 60.0))
    while True:
        status = _status_of(asp, plan)
        if status in bad:
            raise AssertionError(f"scaling plan reached {status!r}, waiting for {want!r}")
        if status == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"plan status stayed {status!r}, waiting for {want!r}")
        time.sleep(_POLL_S)


def _cleanup_plan(asp, plan):
    """Delete version 1 of the plan, waiting out an in-flight change, then wait until it lists no more."""
    for attempt in range(8):
        try:
            asp.delete_scaling_plan(ScalingPlanName=plan, ScalingPlanVersion=1)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ObjectNotFoundException":
                return
            if code != "ConcurrentUpdateException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))
    deadline = time.monotonic() + 300.0
    while _status_of(asp, plan) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"scaling plan {plan!r} still listed 300 s after its delete")
        time.sleep(_POLL_S)


def _cleanup_table(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _delete_records(ct, since, ids):
    """DeleteScalingPlan records since ``since`` keyed by requestID, limited to ``ids``."""
    got = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "DeleteScalingPlan"}],
        StartTime=since)
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in ids:
                got[record["requestID"]] = record
    return got


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteScalingPlan refused for a version the plan lacks is recorded in CloudTrail with its
    error code and message, and both it and the accepted delete name the calling identity.

    Reference: https://docs.aws.amazon.com/autoscaling/plans/userguide/logging-using-cloudtrail.html
    """
    asp = ctx.client("autoscaling-plans")
    ct = ctx.client("cloudtrail")
    ddb = ctx.client("dynamodb")
    caller = ctx.client("sts").get_caller_identity()
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    table = ctx.unique_name("sim2real-xsvc-asp-id-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": table}],
    )
    ctx.on_cleanup(lambda t=table: _cleanup_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    plan = ctx.unique_name("sim2real-xsvc-asp-who-")
    ctx.on_cleanup(lambda p=plan: _cleanup_plan(asp, p))
    asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real", "Values": [table]}]},
        ScalingInstructions=[{
            "ServiceNamespace": "dynamodb",
            "ResourceId": f"table/{table}",
            "ScalableDimension": "dynamodb:table:ReadCapacityUnits",
            "MinCapacity": 1,
            "MaxCapacity": 3,
            "TargetTrackingConfigurations": [{
                "PredefinedScalingMetricSpecification": {
                    "PredefinedScalingMetricType": "DynamoDBReadCapacityUtilization"},
                "TargetValue": 65.0,
            }],
        }],
    )
    _await(ctx, asp, plan, "Active", ("CreationFailed", "ActiveWithProblems"))

    try:
        result = asp.delete_scaling_plan(ScalingPlanName=plan, ScalingPlanVersion=3)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        refused_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        raise AssertionError(f"deleting version 3 of the plan succeeded: {result!r}")
    message = f"No scaling plan found for scaling plan name: {plan}, version: 3"
    assert refused == ("ObjectNotFoundException", message), (
        f"unexpected refusal of the version 3 delete: {refused!r}")
    status = _status_of(asp, plan)
    assert status == "Active", f"after the refused delete the plan reads {status!r}"

    accepted_id = asp.delete_scaling_plan(
        ScalingPlanName=plan, ScalingPlanVersion=1)["ResponseMetadata"]["RequestId"]
    _await(ctx, asp, plan, None, ("DeletionFailed",))

    ids = {refused_id, accepted_id}
    assert len(ids) == 2, "the refused and the accepted delete share one request id"
    records = {}
    deadline = time.monotonic() + max(5.0, min(_DELIVERY_CEILING_S, _budget(ctx) - 90.0))
    while True:
        try:
            records.update(_delete_records(ct, since, ids))
        except ClientError as exc:
            # LookupEvents allows 2 requests per second; a throttled read finds nothing yet.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
        if set(records) == ids:
            break
        if time.monotonic() > deadline:
            seen = ["refused" if r == refused_id else "accepted" for r in records]
            raise AssertionError(f"CloudTrail delivered only the {seen!r} delete event(s)")
        time.sleep(_POLL_S)

    bad, good = records[refused_id], records[accepted_id]
    assert (bad.get("errorCode"), bad.get("errorMessage")) == ("ObjectNotFoundException", message), (
        f"the refused delete was recorded with {(bad.get('errorCode'), bad.get('errorMessage'))!r}")
    assert bad["requestParameters"] == {"scalingPlanName": plan, "scalingPlanVersion": 3}, (
        f"the refused delete recorded parameters {bad['requestParameters']!r}")
    assert "errorCode" not in good, (
        f"the accepted delete was recorded with errorCode {good['errorCode']!r}")
    assert good["requestParameters"] == {"scalingPlanName": plan, "scalingPlanVersion": 1}, (
        f"the accepted delete recorded parameters {good['requestParameters']!r}")
    for label, record in (("refused", bad), ("accepted", good)):
        who = record["userIdentity"]
        assert who.get("arn") == caller["Arn"], (
            f"the {label} delete names a different principal ARN than the caller")
        assert who.get("principalId") == caller["UserId"], (
            f"the {label} delete names a different principalId than the caller")
        assert who.get("accountId") == ctx.account, (
            f"the {label} delete names another account in userIdentity")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
