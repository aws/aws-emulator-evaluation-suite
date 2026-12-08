"""deploy-redshift-integration-dynamodb-source-round-trip-rename-then-delete."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-redshift-integration-dynamodb-source-round-trip-rename-then-delete"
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


# ---- Check-specific: the source table, the target warehouse, the template, then run(). ----

_INTEGRATION_GONE = ("IntegrationNotFoundFault", "The requested integration doesn't exist.")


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


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's DynamoDB-to-Redshift integration reads back through Redshift by name, source and target.

    Renaming it updates the same ARN in place, and deleting the stack makes DescribeIntegrations 404.
    """
    cf = ctx.client("cloudformation")
    redshift = ctx.client("redshift")
    ddb = ctx.client("dynamodb")
    rss = ctx.client("redshift-serverless")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    table_arn, namespace_arn = _source_and_target(ctx, ddb, rss, redshift, partition)
    # Runs after the stack's delete: the warehouse and table go only once no integration uses them.
    ctx.on_cleanup(lambda: _poll(lambda: _integrations_from(redshift, table_arn), lambda v: v == [],
                                 900, "integrations on the source table gone"))

    stack = ctx.unique_name("sim2real-cfnzetl-")
    first = ctx.unique_name("sim2real-feed-a-")
    stack_id = create_stack(ctx, cf, stack, _template(first, table_arn, namespace_arn, "first"))
    status = wait_stack(cf, stack_id, timeout_s=1500)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: "
        f"{[(e['LogicalResourceId'], e.get('ResourceStatusReason')) for e in stack_events(cf, stack_id) if e['ResourceStatus'].endswith('FAILED')]!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["FeedRef"] == out["FeedArn"], f"Ref {out['FeedRef']!r} != GetAtt {out['FeedArn']!r}"

    # Ref against an independent listing: every integration on the source table, every page.
    listed = until(lambda: _integrations_from(redshift, table_arn), lambda v: len(v) == 1)
    feed = listed[0]
    arn = feed["IntegrationArn"]
    assert arn == out["FeedRef"], f"listed ARN {arn!r} != Ref {out['FeedRef']!r}"
    arn_shape = (rf"arn:{re.escape(partition)}:redshift:{re.escape(ctx.region)}:{ctx.account}:integration:"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(arn_shape, arn), (
        f"integration ARN has {arn.count(':')} colons and resource part "
        f"{arn.split(':', 5)[-1].split(':', 1)[0]!r}; expected integration:<uuid> in this partition, region and account"
    )
    got = {k: feed.get(k) for k in ("IntegrationName", "SourceArn", "TargetArn")}
    assert got == {"IntegrationName": first, "SourceArn": table_arn, "TargetArn": namespace_arn}, (
        f"integration reads {got!r}"
    )
    assert _user_tags(feed) == {"sim2real": stack, "sim2real-feed": "first"}, (
        f"integration tags {_user_tags(feed)!r}"
    )
    # The GetAtt is a UTC string whose sub-second digits are not a decimal fraction; seconds agree.
    service_utc = feed["CreateTime"].astimezone(datetime.timezone.utc)
    whole = (out["FeedCreated"][:19], out["FeedCreated"][-1:])
    assert whole == (service_utc.strftime("%Y-%m-%dT%H:%M:%S"), "Z"), (
        f"GetAtt CreateTime {out['FeedCreated']!r} != service {feed['CreateTime']!r}"
    )

    # The target warehouse sees the same integration as inbound.
    active = _poll(lambda: redshift.describe_integrations(IntegrationArn=arn)["Integrations"][0],
                   lambda i: i["Status"] in ("active", "failed", "needs_attention"), 1500,
                   f"integration {first} settled")
    assert active["Status"] == "active", f"integration settled at {active['Status']!r}: {active!r}"
    inbound = paginate(redshift, "describe_inbound_integrations", "InboundIntegrations",
                       TargetArn=namespace_arn)
    seen = [(i["IntegrationArn"], i["SourceArn"]) for i in inbound]
    assert seen == [(arn, table_arn)], f"target lists inbound {seen!r}"

    # Renaming is an in-place update: the same ARN and CreateTime carry the new name and tag.
    second = ctx.unique_name("sim2real-feed-b-")
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(second, table_arn, namespace_arn, "second"))
    status = wait_stack(cf, stack_id, timeout_s=1200)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    renamed = until(lambda: _integrations_from(redshift, table_arn),
                    lambda v: [i["IntegrationName"] for i in v] == [second]
                    and _user_tags(v[0]).get("sim2real-feed") == "second")
    after = {k: renamed[0].get(k) for k in ("IntegrationArn", "CreateTime", "SourceArn")}
    assert after == {"IntegrationArn": arn, "CreateTime": feed["CreateTime"],
                     "SourceArn": table_arn}, f"renamed integration reads {after!r}"
    assert stack_outputs(cf, stack_id)["FeedRef"] == arn, "Ref changed across an in-place rename"

    delete_stack(cf, stack_id)
    until_raises(lambda: redshift.describe_integrations(IntegrationArn=arn), timeout_s=900)
    expect_error(lambda: redshift.describe_integrations(IntegrationArn=arn), *_INTEGRATION_GONE)
    gone = _integrations_from(redshift, table_arn)
    assert gone == [], f"the source table still lists integrations {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
