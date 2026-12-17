"""deploy-iot-topic-rule-sql-filters-and-projects-into-its-queue."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-iot-topic-rule-sql-filters-and-projects-into-its-queue"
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


# ---- Check-specific: the template, then run(). ----

_SQL_VERSION = "2016-03-23"


def _sql(topic_root):
    return (f"SELECT temperature, seq, topic(3) AS device FROM '{topic_root}/+/telemetry' "
            "WHERE temperature > 30")


def _template(rule, queue, role, topic_root):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue}},
            "RuleRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }]},
                "Policies": [{"PolicyName": "send-to-inbox", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                   "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]}}],
                }}],
            }},
            "Rule": {"Type": "AWS::IoT::TopicRule", "Properties": {
                "RuleName": rule,
                "TopicRulePayload": {
                    "Sql": _sql(topic_root),
                    "AwsIotSqlVersion": _SQL_VERSION,
                    "RuleDisabled": False,
                    "Actions": [{"Sqs": {
                        "QueueUrl": {"Ref": "Inbox"},
                        "RoleArn": {"Fn::GetAtt": ["RuleRole", "Arn"]},
                        "UseBase64": False,
                    }}],
                },
            }},
        },
        "Outputs": {
            "RuleRef": {"Value": {"Ref": "Rule"}},
            "RuleArn": {"Value": {"Fn::GetAtt": ["Rule", "Arn"]}},
            "QueueUrl": {"Value": {"Ref": "Inbox"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["RuleRole", "Arn"]}},
        },
    })


def _drain(sqs, url):
    """Bodies of whatever the queue returns in one short poll, each deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for m in msgs.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _publish(data, topic, payload):
    data.publish(topic=topic, qos=1, payload=json.dumps(payload).encode())


def _until_delivered(sqs, url, seq, seen, timeout_s=60.0):
    """Drain until the projection carrying ``seq`` arrives; everything read lands in ``seen``."""
    deadline = time.monotonic() + timeout_s
    while True:
        seen.extend(_drain(sqs, url))
        if any(m.get("seq") == seq for m in seen):
            return True
        if time.monotonic() > deadline:
            return False


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stack's IoT topic rule reads back as templated and runs its SQL on published messages: only
    a reading above the WHERE bound reaches the stack's queue, projected with its topic segment.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    sqs = ctx.client("sqs")
    stack = ctx.unique_name("sim2real-cfniotrule-")
    rule = stack.replace("-", "_")
    queue = ctx.unique_name("sim2real-iotrule-q-")
    role = ctx.unique_name("sim2real-iotrule-r-")
    topic_root = f"sim2real/{rule}"

    stack_id = create_stack(ctx, cf, stack, _template(rule, queue, role, topic_root),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["RuleRef"] == rule, f"Ref of the rule is {out['RuleRef']!r}, expected {rule!r}"
    listed = until(lambda: [r["ruleName"] for r in paginate(iot, "list_topic_rules", "rules")
                            if r["ruleName"] == rule], bool)
    assert listed == [rule], f"ListTopicRules found {listed!r}"

    got = iot.get_topic_rule(ruleName=rule)
    assert got["ruleArn"] == out["RuleArn"], (
        f"GetTopicRule ruleArn {got['ruleArn']!r} != GetAtt Arn {out['RuleArn']!r}"
    )
    read = {k: got["rule"].get(k) for k in ("ruleName", "sql", "awsIotSqlVersion", "ruleDisabled",
                                            "actions")}
    want = {"ruleName": rule, "sql": _sql(topic_root), "awsIotSqlVersion": _SQL_VERSION,
            "ruleDisabled": False,
            "actions": [{"sqs": {"queueUrl": out["QueueUrl"], "roleArn": out["RoleArn"],
                                 "useBase64": False}}]}
    assert read == want, f"GetTopicRule reads {read!r}, expected {want!r}"

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    url = out["QueueUrl"]

    # The rule's role is new, so the first matching publishes may land before IAM serves it:
    # republish a matching reading, bounded, until one projection arrives.
    seen: list = []
    arrived = False
    for seq in range(1, 6):
        _publish(data, f"{topic_root}/kiln/telemetry", {"temperature": 41, "seq": seq, "x": 1})
        if _until_delivered(sqs, url, seq, seen, timeout_s=30.0):
            arrived = True
            break
    assert arrived, f"no matching reading reached the queue; it held {seen!r}"
    first = [m for m in seen if m.get("seq") == seq]
    # Delivery is at least once: every copy of the reading carries the same projection.
    assert first and all(m == {"temperature": 41, "seq": seq, "device": "kiln"}
                         for m in first), (
        f"the projection of reading {seq} was {first!r}"
    )

    # A reading at or below the bound is filtered out, while a later matching reading arrives.
    # Delivery is at least once, so a repeat or a late earlier reading may share the window.
    seen = []
    _publish(data, f"{topic_root}/cellar/telemetry", {"temperature": 30, "seq": 100})
    _publish(data, f"{topic_root}/kiln/telemetry", {"temperature": 55, "seq": 101})
    start = time.monotonic()
    assert _until_delivered(sqs, url, 101, seen), f"the matching reading 101 never arrived: {seen!r}"
    latency = time.monotonic() - start
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_drain(sqs, url))
    filtered = [m for m in seen if m.get("seq") == 100]
    assert filtered == [], f"the reading at the bound reached the queue: {filtered!r}"
    matched = [m for m in seen if m.get("seq") == 101]
    assert matched and all(m == {"temperature": 55, "seq": 101, "device": "kiln"}
                           for m in matched), f"the projection of reading 101 was {matched!r}"
    stray = [m for m in seen if m.get("seq") not in (100, 101)
             and not (m.get("seq") in range(1, 6)
                      and m == {"temperature": 41, "seq": m["seq"], "device": "kiln"})]
    assert stray == [], f"the queue held messages that are no projection of a reading: {stray!r}"

    # Nothing is left in the queue: no message waits, is in flight or is delayed.
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
             "ApproximateNumberOfMessagesDelayed"]
    counts = until(
        lambda: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"],
        lambda a: all(a.get(n) == "0" for n in names), timeout_s=120.0,
    )
    assert all(counts.get(n) == "0" for n in names), f"queue attributes read {counts!r}"

    delete_stack(cf, stack_id)
    remaining = until(lambda: [r["ruleName"] for r in paginate(iot, "list_topic_rules", "rules")
                               if r["ruleName"] == rule], lambda listed: not listed)
    assert remaining == [], f"ListTopicRules still lists the stack's rule {len(remaining)} time(s)"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
