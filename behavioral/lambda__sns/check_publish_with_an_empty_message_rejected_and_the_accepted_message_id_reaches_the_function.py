"""publish-with-an-empty-message-rejected-and-the-accepted-message-id-reaches-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-with-an-empty-message-rejected-and-the-accepted-message-id-reaches-the-function"
GROUP = "sns-trigger"
SERVICES = ["lambda", "sns"]

# Each delivered record becomes a topic tag "got-<MessageId>" whose value is the body's length.
# Errors are caught so the function always succeeds and SNS never retries an invocation.
_SOURCE = '''
import os
import boto3

sns = boto3.client("sns")

def handler(event, context):
    arn = os.environ["TOPIC"]
    ok = []
    for rec in event.get("Records", []):
        body = rec["Sns"]
        try:
            sns.tag_resource(ResourceArn=arn, Tags=[{
                "Key": "got-" + body["MessageId"], "Value": str(len(body.get("Message", "")))}])
            ok.append(1)
        except Exception:
            ok.append(0)
    return {"ok": ok}
'''


def _archive() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("main.py", _SOURCE)
    return raw.getvalue()


def _refusal_of(call):
    """The (code, message) a refused call raises; acceptance is itself a failure."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {value!r}")


def _undo(fn, *gone):
    """Cleanup callable: swallows only the codes meaning the resource is gone."""

    def inner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return inner


def _purge_logs(logs, group, settle=3, nap_s=5.0, cap_s=120.0):
    """Remove ``group`` and keep removing it until ``settle`` reads in a row find nothing."""
    limit = time.monotonic() + cap_s
    misses = 0
    while misses < settle:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < settle:
            if time.monotonic() > limit:
                raise AssertionError(f"log group still recreated after {cap_s}s")
            time.sleep(nap_s)


def _received(sns, arn):
    listed = sns.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"][len("got-"):]: t["Value"] for t in listed if t["Key"].startswith("got-")}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Publishing an empty message to a topic with a Lambda subscriber is refused and runs nothing,
    while a non-empty publish returns the MessageId the function then receives in its event.
    """
    sns = ctx.client("sns")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-mid")

    arn = sns.create_topic(Name=fn, Tags=[{"Key": "sim2real", "Value": "msg-id"}])["TopicArn"]
    ctx.on_cleanup(lambda t=arn: sns.delete_topic(TopicArn=t))

    role = iam.create_role(
        RoleName=fn,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "msg-id"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=fn), "NoSuchEntity"))
    iam.put_role_policy(RoleName=fn, PolicyName="mark-topic", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["sns:TagResource"], "Resource": arn}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=fn, PolicyName="mark-topic"),
                         "NoSuchEntity"))

    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{fn}"))
    package = _archive()
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role, Handler="main.handler",
                Code={"ZipFile": package}, Timeout=30, Environment={"Variables": {"TOPIC": arn}},
                Tags={"sim2real": "msg-id"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM created moments ago.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    # Wait out IAM propagation of the tag grant with direct invokes before SNS ever invokes.
    warm = {"Records": [{"Sns": {"MessageId": "warm", "Message": "w"}}]}
    for attempt in range(10):
        reply = json.loads(lam.invoke(FunctionName=fn, Payload=json.dumps(warm))["Payload"].read())
        if reply.get("ok") == [1]:
            break
        if attempt == 9:
            raise AssertionError(f"the function could not tag its topic: {reply!r}")
        time.sleep(2 ** min(attempt, 4))

    lam.add_permission(FunctionName=fn, StatementId="from-topic", Action="lambda:InvokeFunction",
                       Principal="sns.amazonaws.com", SourceArn=arn)
    sub = sns.subscribe(TopicArn=arn, Protocol="lambda", Endpoint=fn_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    refused = _refusal_of(lambda: sns.publish(TopicArn=arn, Message=""))
    assert refused == ("InvalidParameter", "Invalid parameter: Empty message"), (
        f"an empty Message answered {refused!r}"
    )

    body = "non-empty body"
    accepted = sns.publish(TopicArn=arn, Message=body)["MessageId"]
    stop = time.monotonic() + 120
    got = _received(sns, arn)
    while accepted not in got:
        if time.monotonic() > stop:
            raise AssertionError(f"the accepted publish never reached the function; saw {len(got)}")
        time.sleep(3)
        got = _received(sns, arn)
    assert got[accepted] == str(len(body)), (
        f"the function saw a {got[accepted]!r}-character body, expected {len(body)}"
    )
    # The refused publish minted no MessageId, so the only SNS-delivered record is the accepted one.
    assert set(got) == {"warm", accepted}, (
        f"the function received {len(got) - 1} SNS notification(s), expected exactly 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
