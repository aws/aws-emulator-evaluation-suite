"""manual-sns-trigger-needs-only-the-subscription-and-invoke-grant-to-run-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manual-sns-trigger-needs-only-the-subscription-and-invoke-grant-to-run-the-function"
GROUP = "sns-trigger"
SERVICES = ["lambda", "sns"]

# The handler marks each notification it receives on the topic as a tag keyed by MessageId.
# It always returns normally, so a tagging failure never turns into an invocation retry.
_HANDLER = '''
import os
import boto3

def handler(event, context):
    topic = os.environ["OWN_TOPIC"]
    client = boto3.client("sns")
    marks = []
    for record in event.get("Records", []):
        note = record.get("Sns", {})
        origin = "own" if note.get("TopicArn") == topic else "foreign"
        value = origin + ":" + (note.get("Subject") or "none")
        try:
            client.tag_resource(ResourceArn=topic,
                                Tags=[{"Key": "seen-" + note.get("MessageId", ""), "Value": value}])
            marks.append(True)
        except Exception:
            marks.append(False)
    return {"marked": marks}
'''


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _quiet_if_gone(undo, *gone):
    """Teardown wrapper: a not-found code means already deleted, anything else raises."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _drop_log_group(logs, name, rounds=3, pause_s=5.0, budget_s=120.0):
    """Delete ``name`` until ``rounds`` consecutive reads find it absent; raise past the budget."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < rounds:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < rounds:
            if time.monotonic() > end:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(pause_s)


def _seen_tags(sns, topic_arn):
    tags_now = sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]
    return {t["Key"]: t["Value"] for t in tags_now if t["Key"].startswith("seen-")}


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Lambda subscription plus an sns.amazonaws.com invoke grant is the whole manual trigger:
    the subscription confirms at once and a publish runs the function with the topic's event.
    """
    sns = ctx.client("sns")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-trig")

    topic_arn = sns.create_topic(
        Name=name, Tags=[{"Key": "sim2real", "Value": "manual-trigger"}])["TopicArn"]
    ctx.on_cleanup(lambda arn=topic_arn: sns.delete_topic(TopicArn=arn))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "manual-trigger"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="tag-own-topic", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["sns:TagResource", "sns:UntagResource"],
            "Resource": topic_arn}]}))
    ctx.on_cleanup(_quiet_if_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="tag-own-topic"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip_source()
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": code}, Timeout=30,
                Environment={"Variables": {"OWN_TOPIC": topic_arn}},
                Tags={"sim2real": "manual-trigger"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_quiet_if_gone(lambda: lam.delete_function(FunctionName=name),
                                  "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    # The role's tag permission propagates eventually; a direct invoke proves it is usable.
    probe = {"Records": [{"Sns": {"TopicArn": topic_arn, "MessageId": "probe", "Subject": "p"}}]}
    for attempt in range(10):
        out = json.loads(lam.invoke(FunctionName=name, Payload=json.dumps(probe))["Payload"].read())
        if out.get("marked") == [True]:
            break
        if attempt == 9:
            raise AssertionError(f"the function never managed to tag its topic: {out!r}")
        time.sleep(2 ** min(attempt, 4))
    sns.untag_resource(ResourceArn=topic_arn, TagKeys=["seen-probe"])

    lam.add_permission(
        FunctionName=name, StatementId="topic-invoke", Action="lambda:InvokeFunction",
        Principal="sns.amazonaws.com", SourceArn=topic_arn,
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="lambda", Endpoint=fn_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_quiet_if_gone(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub_arn.startswith(topic_arn + ":"), (
        f"a Lambda subscription did not return a confirmed ARN under the topic: {sub_arn[:20]!r}..."
    )
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert attrs["PendingConfirmation"] == "false", (
        f"a Lambda subscription reported PendingConfirmation {attrs['PendingConfirmation']!r}"
    )
    assert (attrs["Protocol"], attrs["Endpoint"]) == ("lambda", fn_arn), (
        f"subscription protocol {attrs['Protocol']!r} or endpoint differs from the function"
    )

    message_id = sns.publish(TopicArn=topic_arn, Message="run-it", Subject="manual")["MessageId"]
    key = f"seen-{message_id}"
    deadline = time.monotonic() + 120
    seen = _seen_tags(sns, topic_arn)
    while key not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"the function never ran for the publish; marks seen: {len(seen)}")
        time.sleep(3)
        seen = _seen_tags(sns, topic_arn)
    assert seen[key] == "own:manual", (
        f"the invocation saw topic/subject {seen[key]!r}, expected 'own:manual'"
    )
    published_marks = set(seen) - {"seen-probe"}
    assert published_marks == {key}, (
        f"the function ran for {len(published_marks)} published notification(s), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
