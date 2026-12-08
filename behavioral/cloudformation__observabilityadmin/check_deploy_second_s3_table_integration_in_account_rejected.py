"""deploy-second-s3-table-integration-in-account-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-second-s3-table-integration-in-account-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "observabilityadmin"]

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


# ---- Check-specific: the template, then run(). ----

_REFUSED = (
    "Only one S3 Table integration is allowed per account "
    "(Service: ObservabilityAdmin, Status Code: 409, Request ID: <id>) (SDK Attempt Count: <n>)",
    "AlreadyExists",
)


def _template(role_name):
    """A logs-trusted writer role and an S3 Tables integration that names it."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Writer": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "write-tables", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "logs:integrateWithS3Table",
                                   "Resource": {"Fn::Sub": "arn:${AWS::Partition}:logs:"
                                                "${AWS::Region}:${AWS::AccountId}:log-group:*"}}],
                }}],
            }},
            "Integration": {"Type": "AWS::ObservabilityAdmin::S3TableIntegration", "Properties": {
                "Encryption": {"SseAlgorithm": "AES256"},
                "RoleArn": {"Fn::GetAtt": ["Writer", "Arn"]},
            }},
        },
        "Outputs": {"Integration": {"Value": {"Ref": "Integration"}}},
    })


def _deployed_integration(ctx, cf, obs, stack_id, label):
    """Wait the stack to CREATE_COMPLETE; return its integration ARN once it reads as ACTIVE.

    The Ref must be this account's and Region's s3tableintegration ARN with a non-empty id.
    """
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"{label} stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    arn = stack_outputs(cf, stack_id)["Integration"]
    partition = stack_id.split(":")[1]
    shape = f"arn:{partition}:observabilityadmin:{ctx.region}:{ctx.account}:s3tableintegration/"
    suffix = arn[len(shape):] if arn.startswith(shape) else ""
    assert suffix and "/" not in suffix, f"{label} Ref {arn!r} is not an id under {shape!r}"
    got = until(lambda: obs.get_s3_table_integration(Arn=arn), lambda r: r.get("Status") == "ACTIVE")
    assert got["Arn"] == arn, f"{label} integration reads {got['Arn']!r} for Ref {arn!r}"
    return arn


def _listed(obs):
    return [s["Arn"] for s in paginate(obs, "list_s3_table_integrations", "IntegrationSummaries")]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:logs-s3-table-integration")
def run(ctx) -> None:
    """An account holds one S3 Tables integration: a second stack's integration is refused.

    The second stack rolls back with the conflict while the first stays the only one listed; once
    the first stack is gone, the identical template deploys.
    """
    cf = ctx.client("cloudformation")
    obs = ctx.client("observabilityadmin")
    first_role = ctx.unique_name("sim2real-cfns3ti-one-r-")
    second_role = ctx.unique_name("sim2real-cfns3ti-two-r-")
    third_role = ctx.unique_name("sim2real-cfns3ti-three-r-")

    # Positive control: the first integration in the account deploys.
    first_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfns3ti-one-"),
                            _template(first_role), Capabilities=["CAPABILITY_NAMED_IAM"])
    first_arn = _deployed_integration(ctx, cf, obs, first_id, "first")

    # The one break: an integration already exists in this account and Region.
    second_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfns3ti-two-"),
                             _template(second_role), Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, second_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"second stack ended {status!r}"
    rows = validation_rows(cf, second_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, second_id), "Integration"), ctx.account,
                         second_role)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    listed = until(lambda: _listed(obs), lambda arns: first_arn in arns)
    assert listed == [first_arn], f"after the refusal the account lists {listed!r}"

    # Restore: with the first integration's stack deleted, the identical template deploys.
    delete_stack(cf, first_id)
    until_raises(lambda: obs.get_s3_table_integration(Arn=first_arn))
    first_id_part = first_arn.rsplit("/", 1)[1]
    expect_error(lambda: obs.delete_s3_table_integration(Arn=first_arn),
                 "ResourceNotFoundException",
                 f"Integration {first_id_part} from requesterAccountId {ctx.account} not found")
    until(lambda: _listed(obs), lambda arns: arns == [])
    third_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfns3ti-three-"),
                            _template(third_role), Capabilities=["CAPABILITY_NAMED_IAM"])
    third_arn = _deployed_integration(ctx, cf, obs, third_id, "replacement")
    assert third_arn != first_arn, f"the replacement reuses the deleted ARN {third_arn!r}"
    final = until(lambda: _listed(obs), lambda arns: third_arn in arns)
    assert final == [third_arn], f"after the restore the account lists {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
