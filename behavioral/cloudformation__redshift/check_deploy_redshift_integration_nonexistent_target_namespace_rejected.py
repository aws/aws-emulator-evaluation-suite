"""deploy-redshift-integration-nonexistent-target-namespace-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-redshift-integration-nonexistent-target-namespace-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "redshift"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]

# ---- Check-specific: the source table, the target warehouse, the template, then run(). ----

_REFUSED = (
    "You don't have access to zero-ETL integrations because the Amazon Redshift data warehouse "
    "doesn't exist or you don't have the required permissions. Check the resource policy of the "
    "data warehouse and make sure your user or role is specified as an authorized principal. "
    "(Service: Redshift, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "GeneralServiceException",
)


def _poll(read, done, timeout_s, what):
    """Read first, then every 2-5 s until ``done(value)``; fail naming ``what`` past the deadline."""
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)


def _bounded(call, retry_code, attempts=10, cap_s=30):
    """Run ``call`` again while it answers ``retry_code`` (a dependency still settling)."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == attempts - 1:
                raise
            time.sleep(min(2 * 2 ** attempt, cap_s))
    return None


def _drop_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _namespace_absent(rss, name):
    try:
        rss.get_namespace(namespaceName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_namespace(rss, name):
    """Delete once the workgroup has let go of it, then wait until GetNamespace 404s."""
    try:
        _bounded(lambda: rss.delete_namespace(namespaceName=name), "ConflictException")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _poll(lambda: _namespace_absent(rss, name), bool, 600, f"namespace {name} deleted")


def _workgroup_absent(rss, name):
    try:
        rss.get_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_workgroup(rss, name):
    try:
        _bounded(lambda: rss.delete_workgroup(workgroupName=name), "ConflictException")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _poll(lambda: _workgroup_absent(rss, name), bool, 900, f"workgroup {name} deleted")


def _integrations_from(redshift, source_arn):
    return paginate(redshift, "describe_integrations", "Integrations",
                    Filters=[{"Name": "source-arn", "Values": [source_arn]}])


def _table_policy(table_arn, partition, region, account):
    integrations = f"arn:{partition}:redshift:{region}:{account}:integration:*"
    scope = {"StringEquals": {"aws:SourceAccount": account},
             "ArnEquals": {"aws:SourceArn": integrations}}
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "RedshiftReadsAndExportsTable", "Effect": "Allow",
             "Principal": {"Service": "redshift.amazonaws.com"},
             "Action": ["dynamodb:ExportTableToPointInTime", "dynamodb:DescribeTable"],
             "Resource": table_arn, "Condition": scope},
            {"Sid": "RedshiftFollowsExports", "Effect": "Allow",
             "Principal": {"Service": "redshift.amazonaws.com"},
             "Action": "dynamodb:DescribeExport",
             "Resource": f"{table_arn}/export/*", "Condition": scope},
        ],
    }


def _namespace_policy(namespace_arn, table_arn, partition, account):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "redshift.amazonaws.com"},
             "Action": "redshift:AuthorizeInboundIntegration", "Resource": namespace_arn,
             "Condition": {"StringEquals": {"aws:SourceArn": table_arn}}},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "redshift:CreateInboundIntegration", "Resource": namespace_arn},
        ],
    }


def _template(name, source_arn, target_arn, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Feed": {"Type": "AWS::Redshift::Integration", "Properties": {
            "IntegrationName": name,
            "SourceArn": source_arn,
            "TargetArn": target_arn,
            "Tags": [{"Key": "sim2real-feed", "Value": label}],
        }}},
        "Outputs": {
            "FeedRef": {"Value": {"Ref": "Feed"}},
            "FeedArn": {"Value": {"Fn::GetAtt": ["Feed", "IntegrationArn"]}},
            "FeedCreated": {"Value": {"Fn::GetAtt": ["Feed", "CreateTime"]}},
        },
    })


def _user_tags(integration):
    return {t["Key"]: t.get("Value") for t in integration.get("Tags", [])
            if not t["Key"].startswith("aws:")}


def _source_and_target(ctx, ddb, rss, redshift, partition):
    """A PITR table and a case-sensitive serverless warehouse, each authorizing the other side."""
    table = ctx.unique_name("sim2real-cfnzetl-src-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": table}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    # PITR answers ContinuousBackupsUnavailableException until backups settle on a new table.
    _bounded(lambda: ddb.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    ), "ContinuousBackupsUnavailableException")
    ddb.put_resource_policy(ResourceArn=table_arn, Policy=json.dumps(
        _table_policy(table_arn, partition, ctx.region, ctx.account)))

    namespace = ctx.unique_name("sim2real-cfnzetl-ns-")
    namespace_arn = rss.create_namespace(
        namespaceName=namespace, tags=[{"key": "sim2real", "value": namespace}],
    )["namespace"]["namespaceArn"]
    ctx.on_cleanup(lambda: _drop_namespace(rss, namespace))
    _poll(lambda: rss.get_namespace(namespaceName=namespace)["namespace"]["status"],
          lambda s: s == "AVAILABLE", 600, f"namespace {namespace} AVAILABLE")
    redshift.put_resource_policy(ResourceArn=namespace_arn, Policy=json.dumps(
        _namespace_policy(namespace_arn, table_arn, partition, ctx.account)))

    workgroup = ctx.unique_name("sim2real-cfnzetl-wg-")
    # Another workgroup provisioning in the same subnets answers ConflictException until it is done.
    _bounded(lambda: rss.create_workgroup(
        workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
        publiclyAccessible=False, subnetIds=ctx.network().subnet_ids,
        configParameters=[{"parameterKey": "enable_case_sensitive_identifier",
                           "parameterValue": "true"}],
        tags=[{"key": "sim2real", "value": workgroup}],
    ), "ConflictException", cap_s=60)
    ctx.on_cleanup(lambda: _drop_workgroup(rss, workgroup))
    _poll(lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"]["status"],
          lambda s: s == "AVAILABLE", 1200, f"workgroup {workgroup} AVAILABLE")
    return table_arn, namespace_arn



@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack integration whose TargetArn names no namespace fails and leaves no integration.

    Redshift's refusal is the resource's failure reason; the same template naming a real warehouse deploys.
    """
    cf = ctx.client("cloudformation")
    redshift = ctx.client("redshift")
    ddb = ctx.client("dynamodb")
    rss = ctx.client("redshift-serverless")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    table_arn, namespace_arn = _source_and_target(ctx, ddb, rss, redshift, partition)
    ctx.on_cleanup(lambda: _poll(lambda: _integrations_from(redshift, table_arn), lambda v: v == [],
                                 900, "integrations on the source table gone"))
    # Well-formed like the real target, but its namespace id was never created.
    missing_id = str(uuid.uuid5(uuid.NAMESPACE_URL, ctx.unique_name("sim2real-cfnzetl-none-")))
    missing_arn = f"{namespace_arn.rsplit('/', 1)[0]}/{missing_id}"

    feed_name = ctx.unique_name("sim2real-feed-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnzetl-bad-"),
                          _template(feed_name, table_arn, missing_arn, "feed"))
    status = wait_stack(cf, bad_id, timeout_s=900)
    assert status == "ROLLBACK_COMPLETE", f"stack naming no namespace ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Feed"), ctx.account,
                         feed_name, missing_id)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    left = _integrations_from(redshift, table_arn)
    assert left == [], f"the refused stack left integrations on the source {left!r}"

    # Control: the identical integration, only TargetArn naming the warehouse that exists.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnzetl-good-"),
                           _template(feed_name, table_arn, namespace_arn, "feed"))
    status = wait_stack(cf, good_id, timeout_s=1500)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id), 'Feed')!r}"
    )
    listed = until(lambda: _integrations_from(redshift, table_arn), lambda v: len(v) == 1)
    pair = (listed[0]["IntegrationName"], listed[0]["TargetArn"])
    assert pair == (feed_name, namespace_arn), f"control integration reads {pair!r}"
    assert listed[0]["IntegrationArn"] == stack_outputs(cf, good_id)["FeedRef"], (
        f"control Ref differs from listed {listed[0]['IntegrationArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
