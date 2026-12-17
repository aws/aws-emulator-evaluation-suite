"""deploy-table-string-booleans-coerced-and-non-boolean-string-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-table-string-booleans-coerced-and-non-boolean-string-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)
_REJECTED = (
    "Model validation failed ("
    "#/PointInTimeRecoverySpecification/PointInTimeRecoveryEnabled: "
    "expected type: Boolean, found: String\n"
    "#/SSESpecification/SSEEnabled: expected type: Boolean, found: String\n"
    "#/DeletionProtectionEnabled: expected type: Boolean, found: String)",
    "InvalidRequest",
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE."""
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
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events
            if not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def failed_reason(events, logical_id):
    """The reason on the single CREATE_FAILED row of ``logical_id``."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "CREATE_FAILED"]
    assert len(rows) == 1, f"expected one CREATE_FAILED row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` with request ids, tokens, attempt counts, the account and run names masked."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def _expect_error(fn, want):
    """Assert ``fn()`` raises exactly ``want``, a ``(code, message)`` pair."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want[0]} but the call succeeded: {result!r}")


def _poll_s(ctx):
    """A poll's deadline: up to 180 s, leaving the rest of the check's budget for teardown."""
    return max(30.0, min(180.0, (ctx.time_left() or 900.0) - 180))


def until_raises(fn, timeout_s):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def unprotect(cf, ddb, stack_id, names):
    """Once the stack is terminal, turn deletion protection off on each table that still has it."""
    wait_stack(cf, stack_id, timeout_s=_DELETE_BUDGET_S)
    for name in names:
        try:
            table = until(lambda name=name: ddb.describe_table(TableName=name)["Table"],
                          lambda t: t["TableStatus"] == "ACTIVE", timeout_s=300.0)
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ResourceNotFoundException":
                continue
            raise
        if table.get("DeletionProtectionEnabled"):
            ddb.update_table(TableName=name, DeletionProtectionEnabled=False)
            until(lambda name=name: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["TableStatus"] == "ACTIVE" and not t["DeletionProtectionEnabled"],
                  timeout_s=300.0)


def _table(name, pitr, deletion_protection, sse):
    return {"Type": "AWS::DynamoDB::Table", "Properties": {
        "TableName": name,
        "BillingMode": "PAY_PER_REQUEST",
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": pitr},
        "DeletionProtectionEnabled": deletion_protection,
        "SSESpecification": {"SSEEnabled": sse},
    }}


def _good_template(literal_name, param_name, literal_protect):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Flag": {"Type": "String", "AllowedValues": ["true", "false"]}},
        "Conditions": {"FlagOn": {"Fn::Equals": [{"Ref": "Flag"}, "true"]}},
        "Resources": {
            "LiteralTable": _table(literal_name, "true", literal_protect, "true"),
            "ParamTable": _table(
                param_name,
                {"Ref": "Flag"},
                {"Fn::If": ["FlagOn", "true", "false"]},
                {"Fn::If": ["FlagOn", "true", "false"]},
            ),
        },
        "Outputs": {
            "LiteralRef": {"Value": {"Ref": "LiteralTable"}},
            "ParamRef": {"Value": {"Ref": "ParamTable"}},
        },
    })


def _bad_template(name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"YesTable": _table(name, "yes", "false", "true")},
    })


def _settings(ddb, name):
    table = ddb.describe_table(TableName=name)["Table"]
    pitr = ddb.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"]
    return {
        "TableStatus": table["TableStatus"],
        "DeletionProtectionEnabled": table.get("DeletionProtectionEnabled"),
        "SSEStatus": table.get("SSEDescription", {}).get("Status"),
        "SSEType": table.get("SSEDescription", {}).get("SSEType"),
        "PointInTimeRecoveryStatus":
            pitr["PointInTimeRecoveryDescription"]["PointInTimeRecoveryStatus"],
    }


# Every Boolean "true", as created.
_CREATED = {
    "TableStatus": "ACTIVE",
    "DeletionProtectionEnabled": True,
    "SSEStatus": "ENABLED",
    "SSEType": "KMS",
    "PointInTimeRecoveryStatus": "ENABLED",
}
# After the update: the literal deletion protection "false"; every parameter-driven value "false".
_UPDATED = {
    "literal": {**_CREATED, "DeletionProtectionEnabled": False},
    "param": {
        "TableStatus": "ACTIVE",
        "DeletionProtectionEnabled": False,
        "SSEStatus": None,
        "SSEType": None,
        "PointInTimeRecoveryStatus": "DISABLED",
    },
}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Table Boolean properties written as "true"/"false", literally or through a parameter Ref and
    both branches of Fn::If, deploy and update to the matching DynamoDB settings, while "yes" for
    PointInTimeRecoveryEnabled fails the stack and leaves no table.
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    literal_name = ctx.unique_name("sim2real-cfnbool-lit-")
    param_name = ctx.unique_name("sim2real-cfnbool-par-")
    bad_name = ctx.unique_name("sim2real-cfnbool-yes-")

    stack = ctx.unique_name("sim2real-cfnbool-ok-")
    stack_id = create_stack(ctx, cf, stack, _good_template(literal_name, param_name, "true"),
                            Parameters=[{"ParameterKey": "Flag", "ParameterValue": "true"}])
    # Runs before the stack delete: a protected table would fail it.
    ctx.on_cleanup(lambda: unprotect(cf, ddb, stack_id, (literal_name, param_name)))
    status = wait_stack(cf, stack_id, timeout_s=max(60.0, min(600.0, (ctx.time_left() or 900.0) - 300)))
    assert status == "CREATE_COMPLETE", (
        f"string-Boolean stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assert out == {"LiteralRef": literal_name, "ParamRef": param_name}, f"outputs {out!r}"
    listed = set(paginate(ddb, "list_tables", "TableNames",
                          ExclusiveStartTableName="sim2real-cfnbool"))
    assert {literal_name, param_name} <= listed, (
        f"ListTables lacks a stack table; own tables listed: "
        f"{sorted(n for n in listed if n in (literal_name, param_name))!r}"
    )
    for name in (literal_name, param_name):
        got = _settings(ddb, name)
        assert got == _CREATED, f"table {name!r} reads {got!r}, expected {_CREATED!r}"

    # The other branch: literal "false" and Flag "false" through Ref and both Fn::If.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_good_template(literal_name, param_name, "false"),
                    Parameters=[{"ParameterKey": "Flag", "ParameterValue": "false"}])
    status = wait_stack(cf, stack_id, timeout_s=max(60.0, min(900.0, (ctx.time_left() or 900.0) - 300)))
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    for key, name in (("literal", literal_name), ("param", param_name)):
        got = _settings(ddb, name)
        assert got == _UPDATED[key], f"table {name!r} reads {got!r}, expected {_UPDATED[key]!r}"

    # The refused form: a string that is not a Boolean.
    bad_stack = ctx.unique_name("sim2real-cfnbool-bad-")
    bad_id = create_stack(ctx, cf, bad_stack, _bad_template(bad_name))
    status = wait_stack(cf, bad_id, timeout_s=max(60.0, min(600.0, (ctx.time_left() or 900.0) - 240)))
    assert status == "ROLLBACK_COMPLETE", (
        f"'yes' stack ended {status!r}: {decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "YesTable"),
                         ctx.account, bad_name)
    # One non-Boolean string leaves every string Boolean of the resource unconverted.
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    _expect_error(lambda: ddb.describe_table(TableName=bad_name),
                  ("ResourceNotFoundException",
                   f"Requested resource not found: Table: {bad_name} not found"))

    delete_stack(cf, stack_id)
    for name in (literal_name, param_name):
        until_raises(lambda name=name: ddb.describe_table(TableName=name), timeout_s=_poll_s(ctx))
        _expect_error(lambda name=name: ddb.describe_table(TableName=name),
                      ("ResourceNotFoundException",
                       f"Requested resource not found: Table: {name} not found"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
