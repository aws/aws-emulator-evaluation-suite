"""type-activation-unknown-publisher-id-rejected-then-succeeds-with-the-real-one."""
from __future__ import annotations

import json
import re
import time
import uuid

from behavioral_harness import tags

CHECK = "type-activation-unknown-publisher-id-rejected-then-succeeds-with-the-real-one"
GROUP = "deploy"
SERVICES = ["cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack; at most two stacks fit the suites' 1800 s cleanup budget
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


# ---- Check-specific: the template, then run(). ----

# A free, no-external-config public third-party resource type published by the
# AWS Community registry: activating it needs no credentials or account beyond this one.
_REAL_PUBLISHER_ID = "c830e97710da0c9954d80ba8df021e5439e7134b"
_UNKNOWN_PUBLISHER_ID = "0" * 40
_TYPE_NAME = "AwsCommunity::Time::Static"


_REJECTED = (
    f"Type with publisherId {_UNKNOWN_PUBLISHER_ID} and typeName {_TYPE_NAME} not found "
    "(Service: CloudFormation, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)",
    "NotFound",
)


def _activation_template(publisher_id: str, alias: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "resources.cloudformation.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }]},
            }},
            "Activation": {"Type": "AWS::CloudFormation::TypeActivation", "Properties": {
                "TypeName": _TYPE_NAME,
                "TypeNameAlias": alias,
                "PublisherId": publisher_id,
                "Type": "RESOURCE",
                "ExecutionRoleArn": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "AutoUpdate": False,
            }},
        },
        "Outputs": {"ActivationArn": {"Value": {"Ref": "Activation"}}},
    })


def _live(cfn, alias):
    return [t["TypeArn"] for t in paginate(
        cfn, "list_types", "TypeSummaries", Visibility="PRIVATE", Type="RESOURCE",
        DeprecatedStatus="LIVE", Filters={"TypeNamePrefix": alias}) if t["TypeName"] == alias]


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation type activation under a publisher id that does not exist is refused.

    The handler's exact NotFound is graded and no live type of the per-run alias exists, while the
    same template with the real publisher id activates under that alias and reads back.
    """
    cfn = ctx.client("cloudformation")
    # A per-run TypeNameAlias: this run's own private copy, never the account-wide public name.
    alias = f"Sim2real::A{uuid.uuid4().hex[:12]}::Static"

    broken_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-behav-cfn-tabadpub-"),
                             _activation_template(_UNKNOWN_PUBLISHER_ID, alias),
                             Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cfn, broken_id)
    assert status == "ROLLBACK_COMPLETE", f"unknown-publisher stack ended {status!r}"
    got = handler_reason(failed_reason(stack_events(cfn, broken_id), "Activation"), ctx.account)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    assert _live(cfn, alias) == [], f"the refused alias {alias!r} is a live private type"

    # Positive control: the same template, PublisherId given the real publisher.
    fixed_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-behav-cfn-tagoodpub-"),
                            _activation_template(_REAL_PUBLISHER_ID, alias),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cfn, fixed_id)
    assert status == "CREATE_COMPLETE", f"real-publisher stack ended {status!r}"
    arn = stack_outputs(cfn, fixed_id)["ActivationArn"]
    assert _live(cfn, alias) == [arn], f"live private types named {alias!r}: {_live(cfn, alias)!r}"
    activation = cfn.describe_type(Type="RESOURCE", TypeName=alias)
    got = (activation["Arn"], activation["PublisherId"], activation["OriginalTypeName"],
           activation["DeprecatedStatus"])
    assert got == (arn, _REAL_PUBLISHER_ID, _TYPE_NAME, "LIVE"), f"control activation {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
