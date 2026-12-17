"""resubscribing-a-function-with-another-filter-policy-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resubscribing-a-function-with-another-filter-policy-rejected"
GROUP = "sns-trigger"
SERVICES = ["lambda", "sns"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_KEPT = {"lane": ["kept"]}
_OFFERED = {"lane": ["offered"]}

_HANDLER = '''
import json


def handler(event, context):
    for record in event.get("Records", []):
        attrs = record["Sns"].get("MessageAttributes") or {}
        print(json.dumps({"seen": "lane-record",
                          "message_id": record["Sns"]["MessageId"],
                          "lane": (attrs.get("lane") or {}).get("Value")}))
    return {"ok": True}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _deploy(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _seen(logs, group: str, message_id: str) -> list[dict]:
    """Records the function logged for ``message_id``; empty while the log group does not exist."""
    out, token = [], None
    while True:
        kwargs = {"logGroupName": group, "filterPattern": f'"{message_id}"'}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        for event in page.get("events", []):
            line = event["message"].strip()
            if line.startswith("{") and '"lane-record"' in line:
                out.append(json.loads(line))
        token = page.get("nextToken")
        if not token:
            return out


def _latency(ctx, observe, budget_s: float = 120.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, left - 60)
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget:
            raise AssertionError(f"the matching message reached the function within {budget:.0f}s: no")
        time.sleep(2)


def _absent_for(observe, latency_s: float) -> list:
    """Everything ``observe()`` returned over ``max(10 s, 3 x latency_s)``."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _publish(sns, topic: str, lane: str) -> str:
    return sns.publish(TopicArn=topic, Message=f"lane {lane}", MessageAttributes={
        "lane": {"DataType": "String", "StringValue": lane}})["MessageId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Resubscribing a subscribed function with another FilterPolicy is refused with
    InvalidParameter, the subscription keeps its original policy, and the function still receives
    only messages that policy matches.
    """
    iam, lam, sns, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("sns"),
                           ctx.client("logs"))
    fn = ctx.unique_name("sim2real-xsvc-refilter-fn-")
    role = ctx.unique_name("sim2real-xsvc-refilter-role-")

    role_arn = iam.create_role(
        RoleName=role, Tags=_TAG,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY),
                             "NoSuchEntity"))

    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    fn_arn = _deploy(ctx, lam, fn, role_arn)

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-refilter-"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    lam.add_permission(FunctionName=fn, StatementId="from-topic", Action="lambda:InvokeFunction",
                       Principal="sns.amazonaws.com", SourceArn=topic)

    kept = json.dumps(_KEPT)
    sub = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                        Attributes={"FilterPolicy": kept}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    # The legal neighbour: the same endpoint with the same policy resolves to the same subscription.
    same = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                         Attributes={"FilterPolicy": kept}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    assert same == sub, "resubscribing with the identical FilterPolicy did not return the existing subscription"

    got = _refusal(lambda: sns.subscribe(
        TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
        Attributes={"FilterPolicy": json.dumps(_OFFERED)}, ReturnSubscriptionArn=True))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: "
                   "Subscription already exists with different attributes"), (
        f"a conflicting resubscribe answered {got!r}")

    policy = json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert policy == _KEPT, f"the refused resubscribe changed the stored policy to {policy!r}"
    listed = [s["SubscriptionArn"]
              for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
              for s in page["Subscriptions"] if s["Endpoint"] == fn_arn]
    assert listed == [sub], f"the topic lists {len(listed)} subscription(s) for the function, expected 1"

    # One publish per lane, back to back: the kept lane's arrival bounds how long the other waits.
    offered_id = _publish(sns, topic, "offered")
    kept_id = _publish(sns, topic, "kept")
    latency, records = _latency(ctx, lambda: _seen(logs, group, kept_id))
    assert {r["lane"] for r in records} == {"kept"}, f"the delivered record carries lane {records!r}"
    stray = _absent_for(lambda: _seen(logs, group, offered_id), latency)
    assert stray == [], (
        f"{len(stray)} message(s) matching only the refused policy reached the function: {stray!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
