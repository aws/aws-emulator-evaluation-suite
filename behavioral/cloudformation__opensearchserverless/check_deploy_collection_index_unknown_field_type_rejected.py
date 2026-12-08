"""deploy-collection-index-unknown-field-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-collection-index-unknown-field-type-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "opensearchserverless"]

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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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


# ---- Check-specific: the collection the index lives in, the template, then run(). ----

_GONE = "ResourceNotFoundException"


def _ignore_gone(undo):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return go


def _remove_collection(aoss, collection_id):
    """Delete the collection and wait until BatchGetCollection no longer returns it."""
    _ignore_gone(lambda: aoss.delete_collection(id=collection_id))()
    deadline = time.monotonic() + 600
    pause = 2.0
    while aoss.batch_get_collection(ids=[collection_id])["collectionDetails"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"collection {collection_id} still returned after 600s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _ready_collection(ctx, aoss, name):
    """A SEARCH collection whose indexes the account's principals may manage; returns its id.

    The network policy admits only the service itself, and the data policy names the account.
    """
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    net_policy = ctx.unique_name("sim2real-cix-net-")
    aoss.create_security_policy(type="network", name=net_policy, policy=json.dumps([{
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
        "AllowFromPublic": False,
        "SourceServices": ["aoss.amazonaws.com"],
    }]))
    ctx.on_cleanup(_ignore_gone(
        lambda: aoss.delete_security_policy(type="network", name=net_policy)))
    data_policy = ctx.unique_name("sim2real-cix-dap-")
    aoss.create_access_policy(type="data", name=data_policy, policy=json.dumps([{
        "Rules": [{"ResourceType": "index", "Resource": [f"index/{name}/*"],
                   "Permission": ["aoss:CreateIndex", "aoss:DescribeIndex",
                                  "aoss:UpdateIndex", "aoss:DeleteIndex"]}],
        "Principal": [f"arn:{partition}:iam::{ctx.account}:root"],
    }]))
    ctx.on_cleanup(_ignore_gone(
        lambda: aoss.delete_access_policy(type="data", name=data_policy)))

    collection_id = aoss.create_collection(
        name=name, type="SEARCH", standbyReplicas="DISABLED",
        encryptionConfig={"aWSOwnedKey": True}, tags=[{"key": "sim2real", "value": name}],
    )["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _remove_collection(aoss, collection_id))

    detail = until(lambda: aoss.batch_get_collection(ids=[collection_id])["collectionDetails"],
                   lambda d: bool(d) and d[0]["status"] in ("ACTIVE", "FAILED"), timeout_s=900)
    assert detail[0]["status"] == "ACTIVE", f"collection ended {detail[0]['status']!r}"

    # Data access policies take effect after a short delay: an absent index answers not-found
    # once the account's principals may read indexes here.
    absent = ctx.unique_name("sim2real-cix-none-")
    pause = 2.0
    for _ in range(10):
        try:
            aoss.get_index(id=collection_id, indexName=absent)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    gone = ("ResourceNotFoundException", f"Index not found: {absent}")
    expect_error(lambda: aoss.get_index(id=collection_id, indexName=absent), *gone)
    return collection_id


def _template(collection_id, index_name, fields):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Index": {
            "Type": "AWS::OpenSearchServerless::CollectionIndex",
            "Properties": {
                "Id": collection_id,
                "IndexName": index_name,
                "IndexSchema": json.dumps({"mappings": {"properties": fields}}),
            },
        }},
        "Outputs": {"IndexRef": {"Value": {"Ref": "Index"}}},
    })


def _read_index(aoss, collection_id, index_name):
    """GetIndex's schema, which nests settings and mappings under the index name."""
    return aoss.get_index(id=collection_id, indexName=index_name)["indexSchema"][index_name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CollectionIndex whose IndexSchema maps a field to an unknown type fails and rolls back.

    The handler relays OpenSearch's refusal and no index exists, while the same field typed text deploys.
    """
    cf = ctx.client("cloudformation")
    aoss = ctx.client("opensearchserverless")
    collection_id = _ready_collection(ctx, aoss, ctx.unique_name("sim2real-cixt-"))
    good_index = ctx.unique_name("sim2real-cixt-ok-")
    bad_index = ctx.unique_name("sim2real-cixt-bad-")

    # Positive control: the same template with the one field given a type OpenSearch knows.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cixt-okstack-"),
                           _template(collection_id, good_index, {"title": {"type": "text"}}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    control = until(lambda: _read_index(aoss, collection_id, good_index),
                    lambda r: "mappings" in r)
    assert control["mappings"] == {"properties": {"title": {"type": "text"}}}, (
        f"control index mappings {control['mappings']!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cixt-badstack-"),
                          _template(collection_id, bad_index, {"title": {"type": "nosuchtype"}}))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Index")
    got = handler_reason(reason, ctx.account)
    want = (
        "No handler for type [nosuchtype] declared on field [title] (Service: "
        "OpenSearchServerless, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
        "InvalidRequest",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # The refused index was never created, so one read is no race; the control index still serves.
    gone = ("ResourceNotFoundException", f"Index not found: {bad_index}")
    expect_error(lambda: aoss.get_index(id=collection_id, indexName=bad_index), *gone)
    again = _read_index(aoss, collection_id, good_index)
    assert again["mappings"] == control["mappings"], f"control index now {again['mappings']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
