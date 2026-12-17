"""deploy-config-aggregation-authorization-region-move-onto-an-authorized-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-config-aggregation-authorization-region-move-onto-an-authorized-region-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "config"]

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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


# ---- Check-specific: the template, then run(). ----


def _template(region: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Grant": {
                "Type": "AWS::Config::AggregationAuthorization",
                "Properties": {
                    "AuthorizedAccountId": {"Ref": "AWS::AccountId"},
                    "AuthorizedAwsRegion": region,
                },
            },
        },
        "Outputs": {
            "GrantRef": {"Value": {"Ref": "Grant"}},
            "GrantArn": {"Value": {"Fn::GetAtt": ["Grant", "AggregationAuthorizationArn"]}},
        },
    })


def _grants(config, account: str, region: str) -> list[str]:
    """ARNs of every authorization of ``account`` for ``region``, across all pages."""
    return [
        a["AggregationAuthorizationArn"]
        for page in config.get_paginator("describe_aggregation_authorizations").paginate()
        for a in page["AggregationAuthorizations"]
        if a["AuthorizedAccountId"] == account and a["AuthorizedAwsRegion"] == region
    ]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-aggregation-authorization")
def run(ctx) -> None:
    """Moving a stack's AggregationAuthorization onto an already authorized Region fails.

    The update rolls back, both authorizations keep their ARNs, and once the other authorization
    is deleted the identical update replaces the stack's authorization.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-aggregationauthorization.html
    """
    cf = ctx.client("cloudformation")
    config = ctx.client("config")
    stack = ctx.unique_name("sim2real-grantmove-")
    home = ctx.region
    # The authorized Region is only a value Config stores; nothing is created in it.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"

    for region in (home, other):
        found = _grants(config, ctx.account, region)
        assert found == [], (
            f"precondition: no authorization of this account for {region!r}, found {len(found)}"
        )

    held_arn = config.put_aggregation_authorization(
        AuthorizedAccountId=ctx.account, AuthorizedAwsRegion=other,
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["AggregationAuthorization"]["AggregationAuthorizationArn"]
    ctx.on_cleanup(_teardown(lambda: config.delete_aggregation_authorization(
        AuthorizedAccountId=ctx.account, AuthorizedAwsRegion=other)))

    stack_id = create_stack(ctx, cf, stack, _template(home))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    home_arn = stack_outputs(cf, stack_id)["GrantArn"]
    listed = until(lambda: _grants(config, ctx.account, home), bool)
    assert listed == [home_arn], f"{len(listed)} authorization(s) for {home!r}, GetAtt among them"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(other))
    status = wait_stack(cf, stack_id)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"move onto an authorized Region ended {status!r}: {decisive_rows(events, 'Grant')!r}"
    )
    got = handler_reason(failed_reason(events, "Grant", "UPDATE_FAILED"), ctx.account)
    want = (
        "Resource of type 'AWS::Config::AggregationAuthorization' with identifier "
        f"'authorizedAccountId [<account>] and authorizedAwsRegion [{other}]' already exists.",
        "AlreadyExists",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    out = stack_outputs(cf, stack_id)
    assert (out["GrantRef"], out["GrantArn"]) == (f"{ctx.account}|{home}", home_arn), (
        f"the rolled-back stack must keep its authorization for {home!r}, Ref names "
        f"{out['GrantRef'].rpartition('|')[2]!r}"
    )
    assert _grants(config, ctx.account, home) == [home_arn], "the stack's authorization changed"
    assert _grants(config, ctx.account, other) == [held_arn], "the other authorization changed"
    held_tags = {t["Key"]: t["Value"]
                 for t in config.list_tags_for_resource(ResourceArn=held_arn)["Tags"]}
    assert held_tags == {"sim2real": stack}, f"the other authorization's tags: {held_tags!r}"

    # Free the Region, then the identical update replaces the stack's authorization.
    config.delete_aggregation_authorization(AuthorizedAccountId=ctx.account,
                                            AuthorizedAwsRegion=other)
    until(lambda: _grants(config, ctx.account, other), lambda r: r == [])
    cf.update_stack(StackName=stack_id, TemplateBody=_template(other))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"the move after freeing the Region ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Grant')!r}"
    )
    moved = stack_outputs(cf, stack_id)
    assert moved["GrantRef"] == f"{ctx.account}|{other}", (
        f"Ref names {moved['GrantRef'].rpartition('|')[2]!r}, expected {other!r}"
    )
    old = until(lambda: _grants(config, ctx.account, home), lambda r: r == [])
    assert old == [], f"{len(old)} authorization(s) for {home!r} remain after the move"
    now = _grants(config, ctx.account, other)
    assert now == [moved["GrantArn"]], f"{len(now)} authorization(s) for {other!r} after the move"

    delete_stack(cf, stack_id)
    left = _grants(config, ctx.account, other)
    assert left == [], f"{len(left)} authorization(s) for {other!r} remain after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
