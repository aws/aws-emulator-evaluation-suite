"""deploy-iot-topic-rule-name-held-by-stack-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-topic-rule-name-held-by-stack-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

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

    Grade the error afterwards with refusal and framed; a success past the deadline fails.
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


def refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or ""
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def framed(got, code, head, tail):
    """Assert ``got`` is ``(code, head + <value> + tail)``; return the value the request named."""
    assert got[0] == code, f"expected {code!r}, got {got!r}"
    message = got[1]
    assert message.startswith(head) and message.endswith(tail), (
        f"expected a message {head!r}...{tail!r}, got {message!r}"
    )
    return message[len(head):len(message) - len(tail)]


# ---- Check-specific: the template, then run(). ----

_SQL_VERSION = "2016-03-23"


def _sql(topic):
    return f"SELECT * FROM '{topic}'"


def _template(rule, topic):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Rule": {"Type": "AWS::IoT::TopicRule", "Properties": {
                "RuleName": rule,
                "TopicRulePayload": {
                    "Sql": _sql(topic), "AwsIotSqlVersion": _SQL_VERSION,
                    "RuleDisabled": True, "Actions": [],
                },
            }},
        },
        "Outputs": {"RuleRef": {"Value": {"Ref": "Rule"}}},
    })


def _payload(topic):
    return {"sql": _sql(topic), "awsIotSqlVersion": _SQL_VERSION, "ruleDisabled": True,
            "actions": []}


def _rule_listed(iot, name):
    return [r["ruleName"] for r in paginate(iot, "list_topic_rules", "rules")
            if r["ruleName"] == name]


def _delete_rule(iot, name):
    """A cleanup deleting topic rule ``name``; IoT answers a missing rule as unauthorized, so that
    answer counts as gone only once ListTopicRules no longer lists the rule.
    """

    def run_delete() -> None:
        try:
            iot.delete_topic_rule(ruleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException":
                raise
            if _rule_listed(iot, name):
                raise AssertionError(f"topic rule delete refused and the rule still lists: {exc}")

    return run_delete


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic rule name a stack holds is refused by IoT's CreateTopicRule and the stack's rule keeps
    its SQL, while the same payload under an unused name is created.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-cfniotdup-")
    rule = stack.replace("-", "_")
    spare = f"{rule}_spare"
    topic = f"sim2real/{rule}/in"

    stack_id = create_stack(ctx, cf, stack, _template(rule, topic))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["RuleRef"] == rule, "the stack's rule Ref is not its name"

    # Positive control: the identical payload under a name nothing holds is accepted.
    ctx.on_cleanup(_delete_rule(iot, spare))
    iot.create_topic_rule(ruleName=spare, topicRulePayload=_payload(f"{topic}/other"),
                          tags="sim2real=topic-rule")
    assert iot.get_topic_rule(ruleName=spare)["rule"]["sql"] == _sql(f"{topic}/other"), (
        "the control rule does not read back its SQL"
    )

    got = refusal(
        lambda: iot.create_topic_rule(ruleName=rule, topicRulePayload=_payload(f"{topic}/other")))
    named = framed(got, "ResourceAlreadyExistsException", "Topic Rule '",
                   "' already exists for account")
    assert named == rule, f"the refusal names a rule of length {len(named)}, not the requested one"
    held = iot.get_topic_rule(ruleName=rule)["rule"]
    assert (held["sql"], held["ruleDisabled"]) == (_sql(topic), True), (
        f"after the refused create the stack's rule reads {held!r}"
    )
    ids = [r["StackId"] for r in cf.describe_stack_resources(
        StackName=stack_id, LogicalResourceId="Rule")["StackResources"]]
    assert ids == [stack_id], f"the stack's rule resource belongs to {ids!r}"

    # Once the stack releases the name, the identical create succeeds.
    delete_stack(cf, stack_id)
    until_raises(lambda: iot.get_topic_rule(ruleName=rule))
    ctx.on_cleanup(_delete_rule(iot, rule))
    iot.create_topic_rule(ruleName=rule, topicRulePayload=_payload(f"{topic}/other"),
                          tags="sim2real=topic-rule")
    assert iot.get_topic_rule(ruleName=rule)["rule"]["sql"] == _sql(f"{topic}/other"), (
        "the released name does not read back the new SQL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
