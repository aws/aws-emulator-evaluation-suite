"""deploy-quicksight-topicv2-read-back-then-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-topicv2-read-back-then-update-and-stack-delete"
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# QuickSight setup, the template and the check


_NOT_FOUND = ("ResourceNotFoundException", "Resource not found. Please check input before retrying.")
_V1_REFUSED = (
    "InvalidParameterValueException",
    "This operation is not enabled for this topic. Please use new versions of Topic APIs.",
)
_SUBSCRIBED = ("ACCOUNT_CREATED", "ENABLED")
_UNSUBSCRIBED = (None, "UNSUBSCRIBED")


def _subscription_status(qs, account):
    """AccountSubscriptionStatus of the account's QuickSight subscription; None when it has none."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return info.get("AccountSubscriptionStatus")


def _await_subscription(ctx, qs, account, wanted, timeout_s):
    """Read the subscription status, backing off from 2 s to 15 s, until it is one of ``wanted``."""
    left = ctx.time_left()
    budget = timeout_s if left is None else min(timeout_s, max(left - 10.0, 1.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        status = _subscription_status(qs, account)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {status!r}, wanted {wanted!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _cancel_own_subscription(ctx, qs, account):
    """Turn termination protection off, cancel this check's subscription, wait for UNSUBSCRIBED."""
    settled = (*_UNSUBSCRIBED, *_SUBSCRIBED, "ACCOUNT_CREATION_FAILED", "UNSUBSCRIBE_IN_PROGRESS")
    status = _await_subscription(ctx, qs, account, settled, 300.0)
    if status in _UNSUBSCRIBED:
        return
    if status in _SUBSCRIBED:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if status != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _await_subscription(ctx, qs, account, _UNSUBSCRIBED, 600.0)


def _ensure_subscription(ctx, qs, account):
    """Use the account's QuickSight subscription; with none, subscribe and cancel it at the end."""
    status = _subscription_status(qs, account)
    if status in _SUBSCRIBED:
        return
    if status == "UNSUBSCRIBE_IN_PROGRESS":
        _await_subscription(ctx, qs, account, _UNSUBSCRIBED, 600.0)
    qs.create_account_subscription(
        AwsAccountId=account,
        Edition="ENTERPRISE",
        AuthenticationMethod="IAM_ONLY",
        AccountName=ctx.unique_name("sim2real-cfnqs-tp-"),
        NotificationEmail="cfn-quicksight-topic@example.com",
    )
    # Registered first among the teardowns, so LIFO cancels the subscription after the stack.
    ctx.on_cleanup(lambda: _cancel_own_subscription(ctx, qs, account))
    status = _await_subscription(ctx, qs, account, (*_SUBSCRIBED, "ACCOUNT_CREATION_FAILED"),
                                 300.0)
    assert status in _SUBSCRIBED, f"QuickSight subscription ended {status!r}"




def _create_group(ctx, qs, account, name):
    """A QuickSight group in the default namespace, deleted before the subscription is cancelled."""
    group_arn = qs.create_group(AwsAccountId=account, Namespace="default", GroupName=name,
                                Description="sim2real topic reader")["Group"]["Arn"]
    ctx.on_cleanup(lambda: _drop_group(qs, account, name))
    return group_arn


def _drop_group(qs, account, name):
    try:
        qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


_READ_ACTIONS = ["quicksight:DescribeTopic", "quicksight:PassTopic"]


def _athena_policy(bucket):
    """Athena and Glue reads, plus the query-results bucket the check owns."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": [
                "athena:GetWorkGroup", "athena:ListWorkGroups", "athena:StartQueryExecution",
                "athena:GetQueryExecution", "athena:GetQueryResults", "athena:StopQueryExecution",
                "athena:ListDataCatalogs", "athena:GetDataCatalog", "athena:ListDatabases",
                "athena:ListTableMetadata", "athena:GetTableMetadata",
                "glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
            ]},
            {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
             "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject", "s3:PutObject",
                        "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"]},
        ],
    }


def _create_results_bucket(ctx, s3, name):
    """The bucket Athena writes the connection test's results to, emptied and deleted last."""
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kw)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})


def _drop_bucket(s3, name):
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_source_role(ctx, iam, name, bucket):
    """A role QuickSight assumes to reach Athena, deleted after everything that used it."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="athena-read",
                        PolicyDocument=json.dumps(_athena_policy(bucket)))
    return role_arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="athena-read")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _template(topic, description, group_arn, role_arn, bucket):
    source, dataset = f"{topic}-src", f"{topic}-ds"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Queries": {"Type": "AWS::Athena::WorkGroup", "Properties": {
                "Name": f"{topic}-wg",
                "RecursiveDeleteOption": True,
                "WorkGroupConfiguration": {
                    "EnforceWorkGroupConfiguration": True,
                    "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
                },
            }},
            "Source": {"Type": "AWS::QuickSight::DataSource", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DataSourceId": source, "Name": source, "Type": "ATHENA",
                "DataSourceParameters": {"AthenaParameters": {
                    "WorkGroup": {"Ref": "Queries"}, "RoleArn": role_arn}},
            }},
            "Data": {"Type": "AWS::QuickSight::DataSet", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "DataSetId": dataset, "Name": dataset, "ImportMode": "DIRECT_QUERY",
                "PhysicalTableMap": {"rows": {"CustomSql": {
                    "DataSourceArn": {"Fn::GetAtt": ["Source", "Arn"]},
                    "Name": "rows", "SqlQuery": "SELECT 7 AS reading",
                    "Columns": [{"Name": "reading", "Type": "INTEGER"}],
                }}},
                "LogicalTableMap": {"readings": {
                    "Alias": "readings", "Source": {"PhysicalTableId": "rows"}}},
            }},
            "Topic": {"Type": "AWS::QuickSight::TopicV2", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "TopicId": topic,
                "Name": f"{topic} name",
                "Description": description,
                "DataSets": [{"DataSetArn": {"Fn::GetAtt": ["Data", "Arn"]},
                              "DataSetName": dataset}],
                "CustomInstructions": {"CustomInstructionsString": "Answer in metric units."},
                "Permissions": [{"Principal": group_arn, "Actions": _READ_ACTIONS}],
                "Tags": [{"Key": "sim2real-topic", "Value": topic}],
            }},
        },
        "Outputs": {
            "TopicRef": {"Value": {"Ref": "Topic"}},
            "TopicArn": {"Value": {"Fn::GetAtt": ["Topic", "Arn"]}},
            "DataSetArn": {"Value": {"Fn::GetAtt": ["Data", "Arn"]}},
        },
    })


def _failed_reasons(events):
    """``(logical id, reason)`` of every *_FAILED row, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


def _listed(qs, account, topic):
    """Every ListTopicsV2 row naming ``topic``, read across all pages."""
    rows = paginate(qs, "list_topics_v2", "TopicSummaryList", AwsAccountId=account)
    return [r for r in rows if r.get("TopicId") == topic]


def _shown(got):
    """The DescribeTopicV2 fields the template sets."""
    return {
        "Arn": got.get("Arn"), "TopicId": got.get("TopicId"),
        "Name": got["Topic"].get("Name"), "Description": got["Topic"].get("Description"),
        "CustomInstructions": got.get("CustomInstructions"),
        "DataSets": got["Topic"].get("DataSets"),
    }


def _group_actions(qs, account, topic, group_arn):
    """Sorted actions granted to the templated group; the creating caller's owner set is not graded."""
    perms = qs.describe_topic_permissions_v2(AwsAccountId=account, TopicId=topic)["Permissions"]
    return [sorted(p["Actions"]) for p in perms if p["Principal"] == group_arn]


def _tags(qs, arn):
    """The resource's tags as {Key: Value}."""
    return {t["Key"]: t["Value"] for t in qs.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _update_rows(events, stack_id, logical):
    """Statuses of ``logical`` since the stack's last UPDATE_IN_PROGRESS row, oldest first."""
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, "the stack has no UPDATE_IN_PROGRESS event"
    return [e["ResourceStatus"] for e in events[starts[-1]:] if e["LogicalResourceId"] == logical]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight TopicV2 reads back through QuickSight by its topic id.

    Name, description, custom instructions, group permission, tags and ARN match the template; an
    in-place update changes the same topic's description, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    account = ctx.account
    # The role is made before the subscription, which gives IAM time to propagate it.
    bucket = ctx.unique_name("sim2real-cfnqs-results-")
    role_arn = _create_source_role(ctx, ctx.client("iam"),
                                   ctx.unique_name("sim2real-cfnqs-athena-"), bucket)
    _ensure_subscription(ctx, qs, account)
    group_arn = _create_group(ctx, qs, account, ctx.unique_name("sim2real-cfnqs-readers-"))
    _create_results_bucket(ctx, ctx.client("s3"), bucket)

    stack = ctx.unique_name("sim2real-cfnqs-topic-")
    topic = ctx.unique_name("sim2real-cfnqs-t-")
    stack_id = create_stack(ctx, cf, stack,
                            _template(topic, "first description", group_arn, role_arn, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failed_reasons(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:topic/{topic}"

    listed = until(lambda: _listed(qs, account, topic), bool)
    assert [r.get("Arn") for r in listed] == [arn], f"ListTopics rows {listed!r}"
    dataset_arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:dataset/{topic}-ds"
    want_out = {"TopicRef": f"{account}|{topic}", "TopicArn": arn, "DataSetArn": dataset_arn}
    assert out == want_out, f"stack outputs {out!r}, expected {want_out!r}"

    # The first-generation read refuses a topic of this type and points at the V2 operations.
    try:
        qs.describe_topic(AwsAccountId=account, TopicId=topic)
    except ClientError as exc:
        v1 = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("DescribeTopic answered for a TopicV2 topic")
    assert v1 == _V1_REFUSED, f"DescribeTopic on the topic {v1!r}, expected {_V1_REFUSED!r}"

    want = {
        "Arn": arn, "TopicId": topic, "Name": f"{topic} name", "Description": "first description",
        "CustomInstructions": {"CustomInstructionsString": "Answer in metric units."},
        "DataSets": [{"DataSetArn": dataset_arn, "DataSetName": f"{topic}-ds"}],
    }
    shown = _shown(qs.describe_topic_v2(AwsAccountId=account, TopicId=topic))
    assert shown == want, f"DescribeTopicV2 read {shown!r}, expected {want!r}"
    granted = _group_actions(qs, account, topic, group_arn)
    assert granted == [sorted(_READ_ACTIONS)], f"the group's topic permissions {granted!r}"
    want_tags = {"sim2real": stack, "sim2real-topic": topic}
    topic_tags = _tags(qs, arn)
    assert topic_tags == want_tags, f"topic tags {topic_tags!r}"
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Topic")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == f"{account}|{topic}", "the Topic's physical id is not <account>|<topic id>"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(topic, "second description", group_arn, role_arn,
                                           bucket))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    # A replacement would show CREATE_* or DELETE_* rows for the Topic during the update.
    rows = _update_rows(stack_events(cf, stack_id), stack_id, "Topic")
    assert rows == ["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"], f"Topic rows in the update {rows!r}"
    after = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Topic")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert after == physical, "the update gave the Topic a different physical id"
    updated = _shown(until(lambda: qs.describe_topic_v2(AwsAccountId=account, TopicId=topic),
                           lambda r: r["Topic"].get("Description") == "second description"))
    want["Description"] = "second description"
    assert updated == want, f"DescribeTopicV2 after the update {updated!r}, expected {want!r}"
    granted = _group_actions(qs, account, topic, group_arn)
    assert granted == [sorted(_READ_ACTIONS)], f"the group's permissions after update {granted!r}"
    topic_tags = _tags(qs, arn)
    assert topic_tags == want_tags, f"topic tags after the update {topic_tags!r}"

    delete_stack(cf, stack_id)
    read = lambda: qs.describe_topic_v2(AwsAccountId=account, TopicId=topic)  # noqa: E731
    until_raises(read)
    try:
        read()
    except ClientError as exc:
        err = exc.response["Error"]
        got_err = (err.get("Code"), masked(err.get("Message", ""), account, topic))
    else:
        raise AssertionError("the deleted topic still describes")
    assert got_err == _NOT_FOUND, f"read after delete {got_err!r}, expected {_NOT_FOUND!r}"
    assert _listed(qs, account, topic) == [], "the deleted topic is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
