"""deploy-dashboard-id-outside-pattern-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dashboard-id-outside-pattern-rejected"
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






def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text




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


def _listed_ids(qs, account, op, key, id_key, wanted):
    """The ids in ``wanted`` that ``op`` lists, across every page."""
    return sorted(r[id_key] for r in paginate(qs, op, key, AwsAccountId=account)
                  if r[id_key] in wanted)


# Early validation refuses the property before any resource is created, so no resource row exists.
_REFUSED = ("ROLLBACK_COMPLETE", "", [(
    "Board", "PROPERTY_VALIDATION", "FAILED", "FAIL",
    r"Property value [<name>] does not match pattern: ^[\w\-]+$",
    "/Resources/Board/Properties/DashboardId",
)], [])


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight dashboard whose DashboardId breaks its pattern is refused.

    The stack rolls back with no dashboard or data set left, while the same stack with a valid id deploys.
    """
    cf, qs = ctx.client("cloudformation"), ctx.client("quicksight")
    account = ctx.account
    _qs_subscribe(ctx, qs, account)

    tag = [{"Key": "sim2real", "Value": ctx.unique_name("sim2real-cfnqs-dashid-")}]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    source_arn = _athena_source(ctx, qs, tag, partition)

    good_set = ctx.unique_name("sim2real-cfnqs-dashid-okset-")
    good_board = ctx.unique_name("sim2real-cfnqs-dashid-okboard-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnqs-dashid-ok-"), _dash_template(
        good_set, good_board, "Weekly orders", "Overview", "valid id", source_arn))
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}")
    listed = until(lambda: _listed_ids(qs, account, "list_dashboards", "DashboardSummaryList",
                                       "DashboardId", {good_board}), bool)
    assert listed == [good_board], f"the control dashboard lists as {listed!r}"

    bad_set = ctx.unique_name("sim2real-cfnqs-dashid-badset-")
    bad_board = ctx.unique_name("sim2real-cfnqs-dashid-badboard-").replace("-badboard-", ".board.")
    bad_name = ctx.unique_name("sim2real-cfnqs-dashid-bad-")
    bad_id = create_stack(ctx, cf, bad_name, _dash_template(
        bad_set, bad_board, "Weekly orders", "Overview", "dotted id", source_arn))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    rows = [tuple(masked(v, account, bad_board, bad_set) if isinstance(v, str) else v for v in r)
            for r in validation_rows(cf, bad_id)]
    stack_reason = cf.describe_stacks(StackName=bad_id)["Stacks"][0].get("StackStatusReason")
    decided = decisive_rows(stack_events(cf, bad_id), "Orders", "Board")
    got = (status, masked(stack_reason or "", account, bad_board, bad_set), rows, decided)
    assert got == _REFUSED, f"the dotted-id stack reads {got!r}"

    # The refusal left nothing behind: neither the dashboard nor the data set the stack declared.
    assert _listed_ids(qs, account, "list_dashboards", "DashboardSummaryList", "DashboardId",
                       {bad_board}) == [], "the refused dashboard is listed"
    assert _listed_ids(qs, account, "list_data_sets", "DataSetSummaries", "DataSetId",
                       {bad_set}) == [], "the rolled-back data set is listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
