"""asp-plan-create-describe-delete-are-recorded-in-cloudtrail."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asp-plan-create-describe-delete-are-recorded-in-cloudtrail"
GROUP = "audit-trail"
SERVICES = ["autoscaling-plans", "cloudtrail"]

# CloudTrail delivers a management event about 5 minutes after the call on average, with no
# documented bound; this ceiling is cut short by the check's own remaining budget.
_TRAIL_CEILING_S = 1200.0
_POLL_S = 2.0


def _left(ctx, default=1500.0):
    left = ctx.time_left()
    return default if left is None else left


def _plan_status(asp, plan):
    plans = asp.describe_scaling_plans(ScalingPlanNames=[plan])["ScalingPlans"]
    return plans[0]["StatusCode"] if plans else None


def _wait_status(ctx, asp, plan, done, failed, what):
    deadline = time.monotonic() + max(5.0, min(300.0, _left(ctx) - 60.0))
    while True:
        status = _plan_status(asp, plan)
        if status in failed:
            raise AssertionError(f"scaling plan reached {status!r} while waiting for {what}")
        if status == done:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; plan status is {status!r}")
        time.sleep(_POLL_S)


def _remove_plan(asp, plan):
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
    while _plan_status(asp, plan) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"scaling plan {plan!r} still listed 300 s after its delete")
        time.sleep(_POLL_S)


def _remove_table(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _records_by_request(ct, event_name, since, wanted):
    """CloudTrail records of ``event_name`` since ``since`` whose requestID is in ``wanted``."""
    out = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since)
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in wanted:
                out[record["requestID"]] = record
    return out


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateScalingPlan, DescribeScalingPlans and DeleteScalingPlan each leave a CloudTrail
    management event, under their request id, naming the plan and the call's outcome.

    Reference: https://docs.aws.amazon.com/autoscaling/plans/userguide/logging-using-cloudtrail.html
    """
    asp = ctx.client("autoscaling-plans")
    ct = ctx.client("cloudtrail")
    ddb = ctx.client("dynamodb")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    table = ctx.unique_name("sim2real-xsvc-asp-ct-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": table}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    plan = ctx.unique_name("sim2real-xsvc-asp-trail-")
    ctx.on_cleanup(lambda p=plan: _remove_plan(asp, p))
    created = asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real", "Values": [table]}]},
        ScalingInstructions=[{
            "ServiceNamespace": "dynamodb",
            "ResourceId": f"table/{table}",
            "ScalableDimension": "dynamodb:table:WriteCapacityUnits",
            "MinCapacity": 1,
            "MaxCapacity": 2,
            "TargetTrackingConfigurations": [{
                "PredefinedScalingMetricSpecification": {
                    "PredefinedScalingMetricType": "DynamoDBWriteCapacityUtilization"},
                "TargetValue": 55.0,
            }],
        }],
    )
    create_id = created["ResponseMetadata"]["RequestId"]
    assert created["ScalingPlanVersion"] == 1, (
        f"a new scaling plan should be version 1, got {created['ScalingPlanVersion']!r}")
    _wait_status(ctx, asp, plan, "Active", ("CreationFailed", "ActiveWithProblems"),
                 "the plan to become Active")

    described = asp.describe_scaling_plans(ScalingPlanNames=[plan])
    describe_id = described["ResponseMetadata"]["RequestId"]
    listed = [p["ScalingPlanName"] for p in described["ScalingPlans"]]
    assert listed == [plan], f"describing the plan by name returned {listed!r}"

    deleted = asp.delete_scaling_plan(ScalingPlanName=plan, ScalingPlanVersion=1)
    delete_id = deleted["ResponseMetadata"]["RequestId"]
    _wait_status(ctx, asp, plan, None, ("DeletionFailed",), "the plan to stop listing")

    wanted = {create_id: "CreateScalingPlan", describe_id: "DescribeScalingPlans",
              delete_id: "DeleteScalingPlan"}
    assert len(wanted) == 3, f"the three calls did not get distinct request ids: {wanted!r}"
    found = {}
    deadline = time.monotonic() + max(5.0, min(_TRAIL_CEILING_S, _left(ctx) - 90.0))
    while True:
        for name in sorted(set(wanted.values()) - {wanted[r] for r in found}):
            ids = {r for r, n in wanted.items() if n == name}
            try:
                found.update(_records_by_request(ct, name, since, ids))
            except ClientError as exc:
                # LookupEvents allows 2 requests per second; a throttled read finds nothing yet.
                if exc.response["Error"]["Code"] != "ThrottlingException":
                    raise
        if len(found) == len(wanted):
            break
        if time.monotonic() > deadline:
            missing = sorted(wanted[r] for r in wanted if r not in found)
            raise AssertionError(f"CloudTrail never delivered the events of {missing!r}")
        time.sleep(_POLL_S)

    for request_id, name in wanted.items():
        record = found[request_id]
        assert record["eventName"] == name, (
            f"request {name} was recorded as {record['eventName']!r}")
        assert record["eventSource"] == "autoscaling.amazonaws.com", (
            f"{name} was recorded with eventSource {record['eventSource']!r}")
        assert record["awsRegion"] == ctx.region, (
            f"{name} was recorded in region {record['awsRegion']!r}, expected {ctx.region!r}")
        assert record["recipientAccountId"] == ctx.account, (
            f"{name} was recorded for another account (shape {len(record['recipientAccountId'])} "
            f"chars)")
        assert "errorCode" not in record, (
            f"{name} succeeded but was recorded with errorCode {record['errorCode']!r}")
        assert record["readOnly"] is (name == "DescribeScalingPlans"), (
            f"{name} was recorded with readOnly {record['readOnly']!r}")

    create_params = found[create_id]["requestParameters"]
    assert create_params["scalingPlanName"] == plan, (
        f"CreateScalingPlan recorded scalingPlanName {create_params['scalingPlanName']!r}")
    instr = create_params["scalingInstructions"]
    assert [(i["resourceId"], i["minCapacity"], i["maxCapacity"]) for i in instr] == [
        (f"table/{table}", 1, 2)], f"CreateScalingPlan recorded instructions {instr!r}"
    assert found[create_id]["responseElements"] == {"scalingPlanVersion": 1}, (
        f"CreateScalingPlan recorded response {found[create_id]['responseElements']!r}")
    describe_params = found[describe_id]["requestParameters"]
    assert describe_params["scalingPlanNames"] == [plan], (
        f"DescribeScalingPlans recorded parameters {describe_params!r}")
    delete_params = found[delete_id]["requestParameters"]
    assert delete_params == {"scalingPlanName": plan, "scalingPlanVersion": 1}, (
        f"DeleteScalingPlan recorded parameters {delete_params!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
