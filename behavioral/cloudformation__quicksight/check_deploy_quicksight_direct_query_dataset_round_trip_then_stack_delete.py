"""deploy-quicksight-direct-query-dataset-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-direct-query-dataset-round-trip-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

# ---- CloudFormation helpers ----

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


# ---- QuickSight subscription: used when present, else made here and cancelled at teardown. ----

_LIVE = ("ACCOUNT_CREATED", "ENABLED")
_GONE = (None, "UNSUBSCRIBED")


def _qs_state(qs, account):
    """AccountSubscriptionStatus, or None for an account that never subscribed."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    return info.get("AccountSubscriptionStatus")


def _qs_wait(qs, account, wanted, timeout_s):
    """Poll the subscription every 2 s until its status is in ``wanted``; raise past the bound."""
    deadline = time.monotonic() + timeout_s
    state = _qs_state(qs, account)
    while state not in wanted:
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {state!r} after {timeout_s:.0f}s")
        time.sleep(2)
        state = _qs_state(qs, account)
    return state


def _qs_cancel(qs, account, label):
    """Lift termination protection, cancel subscription ``label`` and wait for UNSUBSCRIBED."""
    state = _qs_wait(qs, account, (*_GONE, *_LIVE, "ACCOUNT_CREATION_FAILED",
                                   "UNSUBSCRIBE_IN_PROGRESS"), 600.0)
    if state in _GONE:
        return
    if state in _LIVE:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    state = _qs_wait(qs, account, _GONE, 900.0)
    assert state in _GONE, f"subscription {label!r} ended {state!r}"


def _qs_subscribed(ctx, qs):
    """Use the account's live subscription; without one, subscribe and register its cancel."""
    state = _qs_state(qs, ctx.account)
    if state in _LIVE:
        return
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        _qs_wait(qs, ctx.account, _GONE, 900.0)
    label = ctx.unique_name("sim2real-cfnqs-acct-")
    qs.create_account_subscription(
        AwsAccountId=ctx.account, AccountName=label, NotificationEmail=f"{label}@example.com",
        AuthenticationMethod="IAM_ONLY", Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda acct=ctx.account, name=label: _qs_cancel(qs, acct, name))
    state = _qs_wait(qs, ctx.account, (*_LIVE, "ACCOUNT_CREATION_FAILED"), 600.0)
    assert state in _LIVE, f"QuickSight subscription ended {state!r}"


# ---- Check-specific: the template, then run(). ----

_COLUMNS = [
    {"Name": "region_code", "Type": "STRING"},
    {"Name": "units", "Type": "INTEGER"},
    {"Name": "unit_price", "Type": "DECIMAL"},
]


def _template(bucket, workgroup, role, source_id, dataset_id, dataset_name):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    athena = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["athena:GetWorkGroup", "athena:StartQueryExecution",
                    "athena:GetQueryExecution", "athena:GetQueryResults",
                    "athena:StopQueryExecution"],
         "Resource": {"Fn::Sub": "arn:${AWS::Partition}:athena:${AWS::Region}:"
                                 "${AWS::AccountId}:workgroup/${Queries}"}},
        {"Effect": "Allow",
         "Action": ["athena:ListWorkGroups", "athena:ListDataCatalogs", "athena:ListDatabases",
                    "glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": {"Fn::GetAtt": ["Results", "Arn"]}},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
         "Resource": {"Fn::Sub": "${Results.Arn}/*"}},
    ]}
    sql = "SELECT 'west' AS region_code, 3 AS units, CAST(2.5 AS DECIMAL(10,2)) AS unit_price"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Results": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            }},
            "Queries": {"Type": "AWS::Athena::WorkGroup", "Properties": {
                "Name": workgroup,
                "RecursiveDeleteOption": True,
                "WorkGroupConfiguration": {
                    "EnforceWorkGroupConfiguration": True,
                    "ResultConfiguration": {"OutputLocation": {"Fn::Sub": "s3://${Results}/out/"}},
                },
            }},
            "QueryRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role,
                "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "athena-read", "PolicyDocument": athena}],
            }},
            "Source": {"Type": "AWS::QuickSight::DataSource", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DataSourceId": source_id,
                "Name": "sales source",
                "Type": "ATHENA",
                "DataSourceParameters": {"AthenaParameters": {
                    "WorkGroup": {"Ref": "Queries"}, "RoleArn": {"Fn::GetAtt": ["QueryRole", "Arn"]}}},
            }},
            "Sales": {"Type": "AWS::QuickSight::DataSet", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DataSetId": dataset_id,
                "Name": dataset_name,
                "ImportMode": "DIRECT_QUERY",
                "PhysicalTableMap": {"sales": {"CustomSql": {
                    "DataSourceArn": {"Fn::GetAtt": ["Source", "Arn"]},
                    "Name": "sales query",
                    "SqlQuery": sql,
                    "Columns": _COLUMNS,
                }}},
                "Tags": [{"Key": "sim2real-dataset", "Value": "sales"}],
            }},
        },
        "Outputs": {
            "DataSetRef": {"Value": {"Ref": "Sales"}},
            "DataSetArn": {"Value": {"Fn::GetAtt": ["Sales", "Arn"]}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Source", "Arn"]}},
        },
    })


def _empty_bucket(s3, bucket):
    """Delete every object version in ``bucket`` so the stack can delete it; a gone bucket is done."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def _not_found(dataset_arn):
    return ("ResourceNotFoundException", f"DataSet {dataset_arn} is not found")


def _listed_datasets(qs, account, dataset_id):
    """(Id, Name, ImportMode) of the summaries ListDataSets reports for ``dataset_id``."""
    seen, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = qs.list_data_sets(AwsAccountId=account, MaxResults=100, **kw)
        seen += [(d["DataSetId"], d["Name"], d["ImportMode"])
                 for d in page.get("DataSetSummaries", []) if d["DataSetId"] == dataset_id]
        token = page.get("NextToken")
        if not token:
            return seen


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's direct-query QuickSight dataset reads back through QuickSight by id and ARN.

    Its custom SQL, declared and derived output columns match the template and name the stack's
    Athena data source; a rename keeps the same dataset, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    s3 = ctx.client("s3")
    _qs_subscribed(ctx, qs)
    stack = ctx.unique_name("sim2real-cfnqs-ds-")
    bucket = ctx.unique_name("sim2real-cfnqs-ds-out-")
    workgroup = ctx.unique_name("sim2real-cfnqs-ds-wg-")
    role = ctx.unique_name("sim2real-cfnqs-ds-r-")
    source_id = ctx.unique_name("sim2real-cfnqs-ds-src-")
    dataset_id = ctx.unique_name("sim2real-cfnqs-ds-set-")

    stack_id = create_stack(ctx, cf, stack,
                            _template(bucket, workgroup, role, source_id, dataset_id,
                                      "weekly sales"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    # The data source's connection test writes query results into the stack's bucket.
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}"
    arn, source_arn = f"{prefix}:dataset/{dataset_id}", f"{prefix}:datasource/{source_id}"

    listed = until(lambda: _listed_datasets(qs, ctx.account, dataset_id), bool)
    assert listed == [(dataset_id, "weekly sales", "DIRECT_QUERY")], (
        f"ListDataSets reports {listed!r}"
    )
    # The Ref is the type's primary identifier, AwsAccountId and DataSetId joined by "|".
    want_ref = f"{ctx.account}|{dataset_id}"
    assert out["DataSetRef"] == want_ref, (
        f"Ref of the dataset has the shape {out['DataSetRef'].split('|')!r}"
    )

    source = qs.describe_data_source(AwsAccountId=ctx.account, DataSourceId=source_id)["DataSource"]
    got = {k: source.get(k) for k in ("Arn", "Type", "Status")}
    want = {"Arn": source_arn, "Type": "ATHENA", "Status": "CREATION_SUCCESSFUL"}
    assert got == want, f"data source reads {got!r}, expected {want!r}"
    assert out["SourceArn"] == source_arn, f"GetAtt Arn of the source {out['SourceArn']!r}"

    ds = qs.describe_data_set(AwsAccountId=ctx.account, DataSetId=dataset_id)["DataSet"]
    got = {k: ds.get(k) for k in ("DataSetId", "Arn", "Name", "ImportMode")}
    want = {"DataSetId": dataset_id, "Arn": arn, "Name": "weekly sales",
            "ImportMode": "DIRECT_QUERY"}
    assert got == want, f"dataset reads {got!r}, expected {want!r}"
    assert out["DataSetArn"] == arn, f"GetAtt Arn {out['DataSetArn']!r}, expected {arn!r}"
    custom = ds["PhysicalTableMap"]["sales"]["CustomSql"]
    got = (custom["DataSourceArn"], custom["Name"], custom["Columns"])
    assert got == (source_arn, "sales query", _COLUMNS), f"custom SQL table reads {got!r}"
    derived = [(c["Name"], c["Type"]) for c in ds["OutputColumns"]]
    want_cols = [("region_code", "STRING"), ("units", "INTEGER"), ("unit_price", "DECIMAL")]
    assert derived == want_cols, f"output columns {derived!r}, expected {want_cols!r}"

    tag_rows = qs.list_tags_for_resource(ResourceArn=arn).get("Tags", [])
    got_tags = {t["Key"]: t["Value"] for t in tag_rows}
    want_tags = {"sim2real-dataset": "sales", "sim2real": stack}
    assert got_tags == want_tags, f"dataset tags {got_tags!r}, expected {want_tags!r}"

    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_NAMED_IAM"],
                    TemplateBody=_template(bucket, workgroup, role, source_id, dataset_id,
                                          "monthly sales"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    after = qs.describe_data_set(AwsAccountId=ctx.account, DataSetId=dataset_id)["DataSet"]
    got = {k: after.get(k) for k in ("Arn", "Name", "CreatedTime")}
    want = {"Arn": arn, "Name": "monthly sales", "CreatedTime": ds["CreatedTime"]}
    assert got == want, f"renamed dataset reads {got!r}, expected {want!r}"

    _empty_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_data_set(AwsAccountId=ctx.account, DataSetId=dataset_id))
    expect_error(lambda: qs.describe_data_set(AwsAccountId=ctx.account, DataSetId=dataset_id),
                 *_not_found(arn))
    gone = until(lambda: _listed_datasets(qs, ctx.account, dataset_id),
                 lambda rows: rows == [])
    assert gone == [], f"ListDataSets still reports {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
