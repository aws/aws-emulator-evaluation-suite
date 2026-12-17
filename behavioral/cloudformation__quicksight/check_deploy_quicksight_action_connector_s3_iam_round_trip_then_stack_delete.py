"""deploy-quicksight-action-connector-s3-iam-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-action-connector-s3-iam-round-trip-then-stack-delete"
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


def _template(bucket, role, connector_id, description):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket",
         "Resource": {"Fn::GetAtt": ["Reports", "Arn"]}},
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": {"Fn::Sub": "${Reports.Arn}/*"}},
    ]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reports": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            }},
            "Reader": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role,
                "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "read-reports", "PolicyDocument": reads}],
            }},
            "Connector": {"Type": "AWS::QuickSight::ActionConnector", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "ActionConnectorId": connector_id,
                "Name": "Report bucket reader",
                "Description": description,
                "Type": "AMAZON_S3",
                "AuthenticationConfig": {
                    "AuthenticationType": "IAM",
                    "AuthenticationMetadata": {
                        "IamConnectionMetadata": {"RoleArn": {"Fn::GetAtt": ["Reader", "Arn"]}}},
                },
                "Tags": [{"Key": "sim2real-connector", "Value": "reports"}],
            }},
        },
        "Outputs": {
            "ConnectorRef": {"Value": {"Ref": "Connector"}},
            "ConnectorArn": {"Value": {"Fn::GetAtt": ["Connector", "Arn"]}},
            "ConnectorStatus": {"Value": {"Fn::GetAtt": ["Connector", "Status"]}},
        },
    })


_NOT_FOUND = ("ResourceNotFoundException", "The requested Action Connector resource was not "
                                           "found. Please verify the ActionConnectorId.")


def _listed_connectors(qs, account, connector_id):
    """(Id, Type, Name) of the summaries ListActionConnectors reports for ``connector_id``."""
    seen, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = qs.list_action_connectors(AwsAccountId=account, MaxResults=100, **kw)
        seen += [(c["ActionConnectorId"], c["Type"], c["Name"])
                 for c in page["ActionConnectorSummaries"]
                 if c["ActionConnectorId"] == connector_id]
        token = page.get("NextToken")
        if not token:
            return seen


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's QuickSight Amazon S3 action connector reads back through QuickSight by id and ARN.

    Its type, name, description, status and tags match the template, a description update keeps the
    same connector, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    _qs_subscribed(ctx, qs)
    stack = ctx.unique_name("sim2real-cfnqs-conn-")
    bucket = ctx.unique_name("sim2real-cfnqs-conn-b-")
    role = ctx.unique_name("sim2real-cfnqs-conn-r-")
    connector_id = ctx.unique_name("sim2real-cfnqs-conn-c-")

    stack_id = create_stack(ctx, cf, stack,
                            _template(bucket, role, connector_id, "Reads quarterly reports"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:action-connector/{connector_id}"

    listed = until(lambda: _listed_connectors(qs, ctx.account, connector_id), bool)
    assert listed == [(connector_id, "AMAZON_S3", "Report bucket reader")], (
        f"ListActionConnectors reports {listed!r}"
    )
    # The Ref is the type's primary identifier, ActionConnectorId and AwsAccountId joined by "|".
    want_ref = f"{connector_id}|{ctx.account}"
    assert out["ConnectorRef"] == want_ref, (
        f"Ref of the connector has the shape {out['ConnectorRef'].split('|')!r}"
    )

    conn = qs.describe_action_connector(AwsAccountId=ctx.account,
                                        ActionConnectorId=connector_id)["ActionConnector"]
    got = {k: conn.get(k) for k in ("ActionConnectorId", "Arn", "Type", "Name", "Description",
                                    "Status")}
    want = {"ActionConnectorId": connector_id, "Arn": arn, "Type": "AMAZON_S3",
            "Name": "Report bucket reader", "Description": "Reads quarterly reports",
            "Status": "CREATION_SUCCESSFUL"}
    assert got == want, f"connector reads {got!r}, expected {want!r}"
    assert (out["ConnectorArn"], out["ConnectorStatus"]) == (arn, "CREATION_SUCCESSFUL"), (
        f"GetAtt Arn/Status {out['ConnectorArn']!r}/{out['ConnectorStatus']!r}"
    )
    auth_type = (conn.get("AuthenticationConfig") or {}).get("AuthenticationType")
    assert auth_type == "IAM", f"connector authentication type {auth_type!r}, expected 'IAM'"

    tag_rows = qs.list_tags_for_resource(ResourceArn=arn).get("Tags", [])
    got_tags = {t["Key"]: t["Value"] for t in tag_rows}
    want_tags = {"sim2real-connector": "reports", "sim2real": stack}
    assert got_tags == want_tags, f"connector tags {got_tags!r}, expected {want_tags!r}"

    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_NAMED_IAM"],
                    TemplateBody=_template(bucket, role, connector_id, "Reads annual reports"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    after = until(
        lambda: qs.describe_action_connector(AwsAccountId=ctx.account,
                                             ActionConnectorId=connector_id)["ActionConnector"],
        lambda c: c.get("Description") == "Reads annual reports")
    got = {k: after.get(k) for k in ("Arn", "CreatedTime")}
    want = {"Arn": arn, "CreatedTime": conn["CreatedTime"]}
    assert got == want, f"updated connector reads {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_action_connector(AwsAccountId=ctx.account,
                                                      ActionConnectorId=connector_id))
    expect_error(lambda: qs.describe_action_connector(AwsAccountId=ctx.account,
                                                      ActionConnectorId=connector_id),
                 *_NOT_FOUND)
    gone = until(lambda: _listed_connectors(qs, ctx.account, connector_id),
                 lambda rows: rows == [])
    assert gone == [], f"ListActionConnectors still reports {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
