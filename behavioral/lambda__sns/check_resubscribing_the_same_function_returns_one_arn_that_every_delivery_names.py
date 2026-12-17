"""resubscribing-the-same-function-returns-one-arn-that-every-delivery-names."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resubscribing-the-same-function-returns-one-arn-that-every-delivery-names"
GROUP = "sns-trigger"
SERVICES = ["lambda", "sns"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# Each SNS record the function receives is written as one JSON line naming its message and
# the subscription that delivered it.
_HANDLER = '''
import json


def handler(event, context):
    for record in event.get("Records", []):
        print(json.dumps({"seen": "sns-record",
                          "message_id": record["Sns"]["MessageId"],
                          "subscription": record["EventSubscriptionArn"],
                          "topic": record["Sns"]["TopicArn"]}))
    return {"records": len(event.get("Records", []))}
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out the window in which a new role cannot yet be assumed."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10,
                Tags={"sim2real": CHECK},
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


def _records(logs, group: str, message_id: str) -> list[dict]:
    """The function's logged SNS records for ``message_id``; none while its log group is absent."""
    found, token = [], None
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
            text = event["message"].strip()
            if text.startswith("{") and '"sns-record"' in text:
                found.append(json.loads(text))
        token = page.get("nextToken")
        if not token:
            return found


def _until(ctx, read, what: str, budget_s: float = 120.0):
    """Poll ``read()`` until it returns something truthy, bounded by the check's time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, left - 30))
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(2)


def _endpoint_subscriptions(sns, topic: str, endpoint: str) -> list[str]:
    arns = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic):
        arns += [s["SubscriptionArn"] for s in page["Subscriptions"] if s["Endpoint"] == endpoint]
    return arns


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Subscribing a function a second time with the same attributes returns the ARN of the first,
    confirmed subscription, the topic holds one subscription for it, and the record SNS delivers
    to the function names that ARN as its EventSubscriptionArn.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sns.html
    """
    iam, lam, sns, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("sns"),
                           ctx.client("logs"))
    fn = ctx.unique_name("sim2real-xsvc-resub-fn-")
    role = ctx.unique_name("sim2real-xsvc-resub-role-")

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

    log_group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    fn_arn = _make_function(ctx, lam, fn, role_arn)

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-resub-topic-"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    lam.add_permission(FunctionName=fn, StatementId="from-topic", Action="lambda:InvokeFunction",
                       Principal="sns.amazonaws.com", SourceArn=topic)

    first = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=first), "NotFound"))
    assert first != "pending confirmation", "a same-account function subscription needs no confirmation"
    assert first.startswith(f"{topic}:") and len(first) > len(topic) + 1, (
        f"the subscription ARN is not the topic ARN plus an id: shape {first[len(topic):]!r}")

    second = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn)["SubscriptionArn"]
    assert second == first, (
        f"resubscribing with the same attributes returned a different id {second[len(topic):]!r} "
        f"instead of {first[len(topic):]!r}")
    explicit = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                             ReturnSubscriptionArn=True)["SubscriptionArn"]
    assert explicit == first, (
        f"ReturnSubscriptionArn=true returned {explicit[len(topic):]!r}, not the existing subscription")

    subs = _until(ctx, lambda: _endpoint_subscriptions(sns, topic, fn_arn), "the subscription listing")
    assert subs == [first], f"the topic lists {len(subs)} subscription(s) for the function, expected 1"
    attrs = sns.get_subscription_attributes(SubscriptionArn=first)["Attributes"]
    assert (attrs["Protocol"], attrs["Endpoint"], attrs["PendingConfirmation"]) == (
        "lambda", fn_arn, "false"), (
        f"subscription reads back protocol={attrs['Protocol']!r} "
        f"pending={attrs['PendingConfirmation']!r}")

    message_id = sns.publish(TopicArn=topic, Message=ctx.unique_name("resub-"))["MessageId"]
    got = _until(ctx, lambda: _records(logs, log_group, message_id),
                 "delivery of the published message to the function")
    named = {r["subscription"] for r in got}
    assert named == {first}, (
        f"the delivered record(s) named {len(named)} distinct subscription(s), "
        f"match with the returned ARN: {[n == first for n in named]!r}")
    assert {r["topic"] for r in got} == {topic}, "the delivered record names another topic"

    sns.unsubscribe(SubscriptionArn=first)
    gone = _until(ctx, lambda: not _endpoint_subscriptions(sns, topic, fn_arn) or None,
                  "removal of the subscription from the topic listing")
    assert gone, "the unsubscribed function is still listed"
    try:
        sns.get_subscription_attributes(SubscriptionArn=first)
        raise AssertionError("the unsubscribed ARN still answers GetSubscriptionAttributes")
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFound", "Subscription does not exist"), (
            f"reading the removed subscription gave {err['Code']!r}: {err['Message']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
