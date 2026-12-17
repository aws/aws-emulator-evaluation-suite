"""deploy-quicksight-refresh-schedule-round-trip-update-then-stack-delete."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-refresh-schedule-round-trip-update-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, with its delete registered before the call.

    A stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_QS_LIVE = frozenset({"ACCOUNT_CREATED", "ENABLED"})
_QS_ABSENT = frozenset({"UNSUBSCRIBED"})


def _qs_subscription_state(qs, account):
    """The account's QuickSight subscription status; an account never subscribed reads UNSUBSCRIBED."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "UNSUBSCRIBED"
    return info["AccountSubscriptionStatus"]


def _qs_await(qs, account, wanted, timeout_s):
    """Poll the subscription status until it is in ``wanted``, backing off from 2 s to 15 s."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        state = _qs_subscription_state(qs, account)
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {state!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _qs_cancel(qs, account):
    """Turn off termination protection, cancel the subscription this check made, await UNSUBSCRIBED."""
    state = _qs_await(qs, account, _QS_LIVE | _QS_ABSENT | {"ACCOUNT_CREATION_FAILED",
                                                            "UNSUBSCRIBE_IN_PROGRESS"}, 300.0)
    if state in _QS_ABSENT:
        return
    if state in _QS_LIVE:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _qs_await(qs, account, _QS_ABSENT, 600.0)


def _qs_subscribe_if_absent(ctx, qs):
    """Use the account's QuickSight subscription, or make one (cancelled in teardown) when it has none.

    Returns True only when this check made the subscription.
    """
    account = ctx.account
    state = _qs_subscription_state(qs, account)
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        state = _qs_await(qs, account, _QS_ABSENT, 600.0)
    if state not in _QS_ABSENT:
        # A subscription someone else made, live or still being created: used, never cancelled.
        _qs_await(qs, account, _QS_LIVE, 300.0)
        return False
    # A cancelled subscription's account name stays reserved, so every run picks a fresh one.
    qs.create_account_subscription(
        AwsAccountId=account,
        AccountName=ctx.unique_name("sim2real-xsvc-cfnqs-"),
        NotificationEmail="quicksight-owner@example.net",
        AuthenticationMethod="IAM_ONLY",
        Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda: _qs_cancel(qs, account))
    state = _qs_await(qs, account, _QS_LIVE | {"ACCOUNT_CREATION_FAILED"}, 300.0)
    assert state in _QS_LIVE, f"QuickSight subscription ended {state!r}"
    return True


_START_AFTER = "2036-05-17T06:45:00Z"
_NOT_ASSUMABLE = ("AccessDeniedException", "Failed to assume your role. Verify the trust "
                  "relationships of the role in the IAM console.")
_SCHEDULE_GONE = ("ResourceNotFoundException",
                  "The given scheduleId does not exist. Please check the schedule Id again.")


def _gone_ok(undo, *codes):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes mean it is gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _csv_source(ctx, qs, s3, iam, tag):
    """A bucket with a two-row CSV, a role QuickSight assumes to read it, and an S3 data source."""
    bucket = ctx.unique_name("sim2real-xsvc-cfnqs-rows-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": tag}]})
    for key, body in (("visits/rows.csv", b"city,visits\nOslo,3\nLima,5\n"),
                      ("visits/manifest.json", json.dumps({
                          "fileLocations": [{"URIs": [f"s3://{bucket}/visits/rows.csv"]}],
                          "globalUploadSettings": {"format": "CSV", "containsHeader": "true"},
                      }).encode())):
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        ctx.on_cleanup(lambda k=key: s3.delete_object(Bucket=bucket, Key=k))

    role = ctx.unique_name("sim2real-xsvc-cfnqs-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": tag}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    read_rows = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/visits/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:{partition}:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-visits",
                        PolicyDocument=json.dumps(read_rows))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=role,
                                                           PolicyName="read-visits"),
                            "NoSuchEntity"))

    source_id = ctx.unique_name("sim2real-xsvc-cfnqs-src-")
    params = {"S3Parameters": {"ManifestFileLocation": {"Bucket": bucket,
                                                        "Key": "visits/manifest.json"},
                               "RoleArn": role_arn}}
    ctx.on_cleanup(_gone_ok(lambda: qs.delete_data_source(AwsAccountId=ctx.account,
                                                          DataSourceId=source_id),
                            "ResourceNotFoundException"))
    # A just-made role is not assumable by QuickSight at once; the create is retried, bounded.
    pause = 2.0
    for attempt in range(9):
        try:
            qs.create_data_source(AwsAccountId=ctx.account, DataSourceId=source_id,
                                  Name=source_id, Type="S3", DataSourceParameters=params,
                                  Tags=[{"Key": "sim2real", "Value": tag}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) != _NOT_ASSUMABLE or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    source = until(lambda: qs.describe_data_source(AwsAccountId=ctx.account,
                                                   DataSourceId=source_id)["DataSource"],
                   lambda d: not d["Status"].endswith("_IN_PROGRESS"), 180.0)
    assert source["Status"] == "CREATION_SUCCESSFUL", (
        f"S3 data source ended {source['Status']!r}: {source.get('ErrorInfo')!r}"
    )
    return source["Arn"]


def _spice_data_set(ctx, qs, source_arn, tag):
    """A SPICE data set over the CSV; returns once its initial ingestion has completed."""
    data_set_id = ctx.unique_name("sim2real-xsvc-cfnqs-ds-")
    qs.create_data_set(
        AwsAccountId=ctx.account, DataSetId=data_set_id, Name=data_set_id, ImportMode="SPICE",
        PhysicalTableMap={"visits": {"S3Source": {
            "DataSourceArn": source_arn,
            "UploadSettings": {"Format": "CSV", "ContainsHeader": True},
            "InputColumns": [{"Name": "city", "Type": "STRING"},
                             {"Name": "visits", "Type": "STRING"}],
        }}},
        Tags=[{"Key": "sim2real", "Value": tag}],
    )
    ctx.on_cleanup(_gone_ok(lambda: qs.delete_data_set(AwsAccountId=ctx.account,
                                                       DataSetId=data_set_id),
                            "ResourceNotFoundException"))
    # Waiting for the initial ingestion keeps the source's bucket and role in use until it ends.
    runs = until(lambda: qs.list_ingestions(AwsAccountId=ctx.account,
                                            DataSetId=data_set_id)["Ingestions"],
                 lambda rows: bool(rows) and all(r["IngestionStatus"] in
                                                 ("COMPLETED", "FAILED", "CANCELLED")
                                                 for r in rows), 300.0)
    states = [(r["IngestionStatus"], r.get("RowInfo", {}).get("RowsIngested")) for r in runs]
    assert states == [("COMPLETED", 2)], f"initial ingestion ended {states!r}"
    return data_set_id


def _template(data_set_id, schedule_id, day, time_of_day):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Weekly": {"Type": "AWS::QuickSight::RefreshSchedule", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "DataSetId": data_set_id,
            "Schedule": {
                "ScheduleId": schedule_id,
                "RefreshType": "FULL_REFRESH",
                "StartAfterDateTime": _START_AFTER,
                "ScheduleFrequency": {"Interval": "WEEKLY", "RefreshOnDay": {"DayOfWeek": day},
                                      "TimeOfTheDay": time_of_day, "TimeZone": "UTC"},
            },
        }}},
        "Outputs": {
            "ScheduleRef": {"Value": {"Ref": "Weekly"}},
            "ScheduleArn": {"Value": {"Fn::GetAtt": ["Weekly", "Arn"]}},
        },
    })


def _expected(schedule_id, day, time_of_day):
    return {
        "ScheduleId": schedule_id,
        "RefreshType": "FULL_REFRESH",
        "StartAfterDateTime": datetime.datetime(2036, 5, 17, 6, 45, tzinfo=datetime.timezone.utc),
        "ScheduleFrequency": {"Interval": "WEEKLY", "RefreshOnDay": {"DayOfWeek": day},
                              "TimeOfTheDay": time_of_day, "Timezone": "UTC"},
    }


def _listed(qs, account, data_set_id):
    rows = qs.list_refresh_schedules(AwsAccountId=account,
                                     DataSetId=data_set_id)["RefreshSchedules"]
    return {r["ScheduleId"]: r for r in rows}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation refresh schedule on a SPICE data set reads back through QuickSight.

    Frequency, day, time, zone, start and type match, an update moves the same schedule to
    another day and time, and deleting the stack removes it while the data set stays.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    if _qs_subscribe_if_absent(ctx, qs):
        # A new subscription has no SPICE capacity; buying on demand lets the data set ingest.
        qs.update_spice_capacity_configuration(AwsAccountId=ctx.account,
                                               PurchaseMode="AUTO_PURCHASE")
        ctx.on_cleanup(lambda: qs.update_spice_capacity_configuration(
            AwsAccountId=ctx.account, PurchaseMode="MANUAL"))
    stack = ctx.unique_name("sim2real-xsvc-cfnqs-sched-")
    source_arn = _csv_source(ctx, qs, ctx.client("s3"), ctx.client("iam"), stack)
    data_set_id = _spice_data_set(ctx, qs, source_arn, stack)
    schedule_id = ctx.unique_name("sim2real-weekly-")

    stack_id = create_stack(ctx, cf, stack, _template(data_set_id, schedule_id, "SUNDAY", "04:30"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:dataset/{data_set_id}"
           f"/refresh-schedule/{schedule_id}")
    ref = f"{ctx.account}|{data_set_id}|{schedule_id}"
    assert (out["ScheduleRef"], out["ScheduleArn"]) == (ref, arn), (
        f"Ref/GetAtt Arn {out['ScheduleRef']!r}/{out['ScheduleArn']!r}, expected {ref!r}/{arn!r}"
    )

    listed = until(lambda: _listed(qs, ctx.account, data_set_id), lambda s: schedule_id in s)
    assert listed[schedule_id].get("Arn") == arn, f"listed Arn {listed[schedule_id].get('Arn')!r}"
    described = qs.describe_refresh_schedule(AwsAccountId=ctx.account, DataSetId=data_set_id,
                                             ScheduleId=schedule_id)
    want = _expected(schedule_id, "SUNDAY", "04:30")
    assert (described["Arn"], described["RefreshSchedule"]) == (arn, want), (
        f"DescribeRefreshSchedule {described['Arn']!r} {described['RefreshSchedule']!r}, "
        f"expected {want!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(data_set_id, schedule_id, "WEDNESDAY", "22:15"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    want = _expected(schedule_id, "WEDNESDAY", "22:15")
    moved = until(lambda: _listed(qs, ctx.account, data_set_id),
                  lambda s: s.get(schedule_id, {}).get("ScheduleFrequency")
                  == want["ScheduleFrequency"])
    assert list(moved) == [schedule_id], f"schedules after the update {sorted(moved)!r}"
    described = qs.describe_refresh_schedule(AwsAccountId=ctx.account, DataSetId=data_set_id,
                                             ScheduleId=schedule_id)
    assert (described["Arn"], described["RefreshSchedule"]) == (arn, want), (
        f"after the update {described['Arn']!r} {described['RefreshSchedule']!r}"
    )

    delete_stack(cf, stack_id)
    read = lambda: qs.describe_refresh_schedule(  # noqa: E731
        AwsAccountId=ctx.account, DataSetId=data_set_id, ScheduleId=schedule_id)
    until_raises(read)
    expect_error(read, *_SCHEDULE_GONE)
    left = until(lambda: _listed(qs, ctx.account, data_set_id), lambda s: schedule_id not in s)
    assert left == {}, f"schedules left on the data set {sorted(left)!r}"
    still = qs.describe_data_set(AwsAccountId=ctx.account, DataSetId=data_set_id)["DataSet"]
    assert still["DataSetId"] == data_set_id, f"data set reads {still.get('DataSetId')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
