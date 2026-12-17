"""deploy-dashboard-definition-update-publishes-new-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dashboard-definition-update-publishes-new-version"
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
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


_ARN_TOKEN = re.compile(r"arn:\S+")


def expect_not_found(fn, message):
    """Assert ``fn()`` raises ResourceNotFoundException reading ``message`` once each ARN is <arn>.

    The ARN carries the run's account, region and id, so only the wording around it is graded.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), _ARN_TOKEN.sub("<arn>", err.get("Message") or ""))
        assert got == ("ResourceNotFoundException", message), f"expected not-found, got {err!r}"
        return
    raise AssertionError(f"expected ResourceNotFoundException but the call succeeded: {result!r}")


# ---- Check-specific: account setup, the Athena source, the template, then run(). ----

def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _qs_account_state(qs, account):
    """AccountSubscriptionStatus, or None for an account that never subscribed."""
    try:
        return qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"][
            "AccountSubscriptionStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _qs_wait_state(ctx, qs, account, wanted, budget_s):
    """Poll the subscription every 2 s until its state is in ``wanted``; return that state."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, left))
    while True:
        state = _qs_account_state(qs, account)
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription is {state!r}, waited for {wanted!r}")
        time.sleep(2)


def _qs_unsubscribe(ctx, qs, account):
    """Lift termination protection, cancel this check's subscription and wait for UNSUBSCRIBED."""
    state = _qs_wait_state(ctx, qs, account, {None, "UNSUBSCRIBED", "ACCOUNT_CREATED", "ENABLED",
                                              "ACCOUNT_CREATION_FAILED",
                                              "UNSUBSCRIBE_IN_PROGRESS"}, 300.0)
    if state in (None, "UNSUBSCRIBED"):
        return
    if state in ("ACCOUNT_CREATED", "ENABLED"):
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _qs_wait_state(ctx, qs, account, {None, "UNSUBSCRIBED"}, 900.0)


def _qs_subscribe(ctx, qs, account):
    """Give the account an Enterprise IAM-only subscription for this check; cancel it last.

    A live subscription is used as it is. A just-cancelled account name stays reserved for a while,
    so every run asks for its own name and waits out a reservation with a bounded backoff.
    """
    state = _qs_account_state(qs, account)
    if state in ("ACCOUNT_CREATED", "ENABLED"):
        return
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        _qs_wait_state(ctx, qs, account, {None, "UNSUBSCRIBED"}, 900.0)
    name = ctx.unique_name("sim2real-cfnqs-acct-")
    pause = 2.0
    for attempt in range(8):
        try:
            qs.create_account_subscription(
                AwsAccountId=account, AccountName=name, Edition="ENTERPRISE",
                AuthenticationMethod="IAM_ONLY", NotificationEmail="cfn-quicksight@example.com",
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ResourceExistsException" or "not available" not in err["Message"]:
                raise
            if attempt == 7:
                raise AssertionError(f"QuickSight account name stayed reserved: {err!r}")
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
    ctx.on_cleanup(lambda: _qs_unsubscribe(ctx, qs, account))
    state = _qs_wait_state(ctx, qs, account, {"ACCOUNT_CREATED", "ENABLED",
                                              "ACCOUNT_CREATION_FAILED"}, 600.0)
    assert state != "ACCOUNT_CREATION_FAILED", "the QuickSight subscription ended ACCOUNT_CREATION_FAILED"


def _empty_bucket_then_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _athena_source(ctx, qs, tag, partition):
    """Results bucket, workgroup, a role only QuickSight may assume, and a connected Athena source.

    A new role is not usable by QuickSight at once and nothing reports when it is, so a refused
    or ACCESS_DENIED source is made again a bounded number of times. Returns the source ARN.
    """
    s3, iam, athena = ctx.client("s3"), ctx.client("iam"), ctx.client("athena")
    bucket = ctx.unique_name("sim2real-cfnqs-dash-out-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    workgroup = ctx.unique_name("sim2real-cfnqs-dash-wg-")
    athena.create_work_group(Name=workgroup, Tags=tag, Configuration={
        "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/query-results/"},
        "EnforceWorkGroupConfiguration": True})
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup,
                                                    RecursiveDeleteOption=True))

    role = ctx.unique_name("sim2real-cfnqs-dash-athena-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    wg_arn = f"arn:{partition}:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": wg_arn,
         "Action": ["athena:StartQueryExecution", "athena:GetQueryExecution",
                    "athena:GetQueryResults", "athena:StopQueryExecution", "athena:GetWorkGroup"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["athena:ListWorkGroups", "athena:ListDataCatalogs", "athena:GetDataCatalog"]},
        {"Effect": "Allow", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Action": ["s3:ListBucket", "s3:GetBucketLocation"]},
        {"Effect": "Allow", "Resource": f"arn:{partition}:s3:::{bucket}/*",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="athena-for-quicksight",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="athena-for-quicksight"), "NoSuchEntity"))

    last = None
    for attempt in range(8):
        source_id = ctx.unique_name("sim2real-cfnqs-dash-src-")
        try:
            qs.create_data_source(
                AwsAccountId=ctx.account, DataSourceId=source_id, Name=source_id, Type="ATHENA",
                Tags=tag, DataSourceParameters={"AthenaParameters": {
                    "WorkGroup": workgroup, "RoleArn": role_arn}})
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] != "AccessDeniedException" or not last["Message"].startswith(
                    "Failed to assume your role"):
                raise
            time.sleep(min(2 ** (attempt + 1), 30))
            continue
        ctx.on_cleanup(_teardown(
            lambda sid=source_id: qs.delete_data_source(AwsAccountId=ctx.account, DataSourceId=sid),
            "ResourceNotFoundException"))
        last = until(lambda sid=source_id: qs.describe_data_source(
            AwsAccountId=ctx.account, DataSourceId=sid)["DataSource"],
            lambda d: d["Status"] in ("CREATION_SUCCESSFUL", "CREATION_FAILED"), 180.0)
        if last["Status"] == "CREATION_SUCCESSFUL":
            return last["Arn"]
        assert last.get("ErrorInfo", {}).get("Type") == "ACCESS_DENIED", (
            f"the Athena source failed for a reason other than role readiness: {last!r}")
        time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError(f"the Athena source never connected: {last!r}")


_SQL = "SELECT 'Lisbon' AS city, 42 AS orders UNION ALL SELECT 'Porto', 17"
_SHEET_ID = "summary"


def _dash_template(dataset_id, dash_id, dash_name, sheet_name, note, source_arn):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Orders": {"Type": "AWS::QuickSight::DataSet", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DataSetId": dataset_id,
                "Name": dataset_id,
                "ImportMode": "DIRECT_QUERY",
                "PhysicalTableMap": {"orders": {"CustomSql": {
                    "DataSourceArn": source_arn, "Name": "orders", "SqlQuery": _SQL,
                    "Columns": [{"Name": "city", "Type": "STRING"},
                                {"Name": "orders", "Type": "INTEGER"}],
                }}},
            }},
            "Board": {"Type": "AWS::QuickSight::Dashboard", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DashboardId": dash_id,
                "Name": dash_name,
                "VersionDescription": note,
                "Definition": {
                    "DataSetIdentifierDeclarations": [
                        {"Identifier": "orders", "DataSetArn": {"Fn::GetAtt": ["Orders", "Arn"]}}],
                    "Sheets": [{"SheetId": _SHEET_ID, "Name": sheet_name, "Visuals": [
                        {"TableVisual": {"VisualId": "orders-by-city", "ChartConfiguration": {
                            "FieldWells": {"TableUnaggregatedFieldWells": {"Values": [
                                {"FieldId": "city-field", "Column": {
                                    "DataSetIdentifier": "orders", "ColumnName": "city"}},
                            ]}}}}}]}],
                },
                "Tags": [{"Key": "dash-owner", "Value": "regional-sales"}],
            }},
        },
        "Outputs": {
            "BoardRef": {"Value": {"Ref": "Board"}},
            "BoardArn": {"Value": {"Fn::GetAtt": ["Board", "Arn"]}},
            "OrdersArn": {"Value": {"Fn::GetAtt": ["Orders", "Arn"]}},
        },
    })


def _summaries(qs, account, dash_id):
    """ListDashboards rows of ``dash_id`` across every page."""
    return [s for s in paginate(qs, "list_dashboards", "DashboardSummaryList", AwsAccountId=account)
            if s["DashboardId"] == dash_id]


def _version(qs, account, dash_id, **kw):
    """(Name, VersionNumber, Status, Description, DataSetArns, sheets) of a dashboard read."""
    d = qs.describe_dashboard(AwsAccountId=account, DashboardId=dash_id, **kw)["Dashboard"]
    v = d["Version"]
    sheets = [(s["SheetId"], s.get("Name")) for s in v.get("Sheets", [])]
    return d["Name"], v["VersionNumber"], v["Status"], v.get("Description"), v["DataSetArns"], sheets


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight data set and dashboard read back through QuickSight, then update.

    The update publishes version 2 while version 1 keeps its sheet; the stack delete removes both.
    """
    cf, qs = ctx.client("cloudformation"), ctx.client("quicksight")
    account = ctx.account
    _qs_subscribe(ctx, qs, account)

    stack = ctx.unique_name("sim2real-cfnqs-dash-")
    tag = [{"Key": "sim2real", "Value": stack}]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    source_arn = _athena_source(ctx, qs, tag, partition)

    dataset_id = ctx.unique_name("sim2real-cfnqs-dash-orders-")
    dash_id = ctx.unique_name("sim2real-cfnqs-dash-board-")
    stack_id = create_stack(ctx, cf, stack, _dash_template(
        dataset_id, dash_id, "Regional orders", "Cities", "first cut", source_arn))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:dashboard/{dash_id}"
    dataset_arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:dataset/{dataset_id}"

    listed = until(lambda: _summaries(qs, account, dash_id), bool)
    got = [(s["Arn"], s["Name"], s.get("PublishedVersionNumber")) for s in listed]
    assert got == [(arn, "Regional orders", 1)], f"ListDashboards rows {got!r}"
    assert (out["BoardArn"], out["OrdersArn"]) == (arn, dataset_arn), f"GetAtt Arn values {out!r}"
    assert out["BoardRef"] == f"{account}|{dash_id}", f"Ref {out['BoardRef']!r}"
    first = _version(qs, account, dash_id)
    assert first == ("Regional orders", 1, "CREATION_SUCCESSFUL", "first cut", [dataset_arn],
                     [(_SHEET_ID, "Cities")]), f"DescribeDashboard read {first!r}"
    ds = qs.describe_data_set(AwsAccountId=account, DataSetId=dataset_id)["DataSet"]
    assert (ds["Arn"], ds["ImportMode"]) == (dataset_arn, "DIRECT_QUERY"), f"data set {ds!r}"
    dash_tags = {t["Key"]: t["Value"] for t in qs.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    assert dash_tags == {"dash-owner": "regional-sales", "sim2real": stack}, f"tags {dash_tags!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_dash_template(
        dataset_id, dash_id, "Regional orders by city", "City totals", "second cut", source_arn))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    listed = until(lambda: _summaries(qs, account, dash_id),
                   lambda rows: [r.get("PublishedVersionNumber") for r in rows] == [2])
    assert [s["Arn"] for s in listed] == [arn], f"the update replaced the dashboard: {listed!r}"
    second = _version(qs, account, dash_id)
    assert second == ("Regional orders by city", 2, "CREATION_SUCCESSFUL", "second cut",
                      [dataset_arn], [(_SHEET_ID, "City totals")]), f"published read {second!r}"
    kept = _version(qs, account, dash_id, VersionNumber=1)
    assert kept[1:] == (1, "CREATION_SUCCESSFUL", "first cut", [dataset_arn],
                        [(_SHEET_ID, "Cities")]), f"version 1 now reads {kept!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_dashboard(AwsAccountId=account, DashboardId=dash_id), 300.0)
    expect_not_found(lambda: qs.describe_dashboard(AwsAccountId=account, DashboardId=dash_id),
                     "Dashboard <arn> is not found")
    assert _summaries(qs, account, dash_id) == [], "the deleted dashboard is still listed"
    until_raises(lambda: qs.describe_data_set(AwsAccountId=account, DataSetId=dataset_id), 300.0)
    expect_not_found(lambda: qs.describe_data_set(AwsAccountId=account, DataSetId=dataset_id),
                     "DataSet <arn> is not found")
    listed_sets = paginate(qs, "list_data_sets", "DataSetSummaries", AwsAccountId=account)
    assert dataset_id not in [s["DataSetId"] for s in listed_sets], "the deleted data set is listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
