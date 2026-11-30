"""publish-over-a-raised-topic-maximum-message-size-rejected."""
from __future__ import annotations

import datetime
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-over-a-raised-topic-maximum-message-size-rejected"
GROUP = "payload-limits"
SERVICES = ["cloudwatch", "lambda", "sns"]

# The handler records the size and digest of each SNS message it receives as a tag on itself,
# and never raises, so no delivery is ever retried.
_HANDLER = """
import hashlib
import time

import boto3

_lam = boto3.client("lambda")


def handler(event, context):
    if event.get("probe"):
        tags = {"probe": "ok"}
    else:
        msg = event["Records"][0]["Sns"]["Message"].encode("utf-8")
        tags = {"len-" + str(len(msg)): hashlib.sha256(msg).hexdigest()}
    delay = 1.0
    for _ in range(8):
        try:
            _lam.tag_resource(Resource=context.invoked_function_arn, Tags=tags)
            return {"tagged": True}
        except Exception:
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    return {"tagged": False}
"""

_RAISED_MAX = 1048576
_DELIVERED_SIZE = 600000
# Lambda's per-function metrics reach CloudWatch a minute or more after the invocation.
METRIC_WAIT_S = 420
DELIVERY_WAIT_S = 120


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _body(size: int, seed: str) -> str:
    """An ASCII body of exactly ``size`` bytes that JSON carries unescaped."""
    unit = hashlib.sha256(seed.encode()).hexdigest()
    return (unit * (size // len(unit) + 1))[:size]


def _execution_role(ctx, iam, name: str, fn_arn: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="tag-self", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="tag-self"), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source()},
                Timeout=90, MemorySize=256, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _size_tags(lam, fn_arn: str) -> dict:
    return {k: v for k, v in lam.list_tags(Resource=fn_arn)["Tags"].items()
            if k.startswith("len-")}


def _sum(cw, metric: str, fn: str, start, end) -> float:
    points = cw.get_metric_statistics(
        Namespace="AWS/Lambda", MetricName=metric,
        Dimensions=[{"Name": "FunctionName", "Value": fn}],
        StartTime=start, EndTime=end, Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(p["Sum"] for p in points)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:metrics", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A topic raised to a 1 MiB MaximumMessageSize accepts 1,048,576 bytes and refuses one more,
    and a message beyond the default 256 KiB reaches a subscribed function intact as an async event.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sns = ctx.client("sns")
    cw = ctx.client("cloudwatch")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    fn = ctx.unique_name("sim2real-xsvc-bigmsgfn-")
    planned_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    role_arn = _execution_role(ctx, iam, ctx.unique_name("sim2real-xsvc-bigmsgrole-"), planned_arn)
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The handler's own permission propagates before any SNS delivery: probe it synchronously.
    direct_invokes = 0
    for attempt in range(10):
        direct_invokes += 1
        out = json.loads(lam.invoke(FunctionName=fn, Payload=b'{"probe": true}')["Payload"].read())
        if out == {"tagged": True}:
            break
        assert attempt < 9, f"the handler could not tag its own function: {out!r}"

    attrs = {"MaximumMessageSize": str(_RAISED_MAX)}
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-bigmsg-"), Attributes=attrs,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    quiet = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-bigmsgq-"), Attributes=attrs,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=quiet), "NotFound"))
    got = sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("MaximumMessageSize")
    assert got == str(_RAISED_MAX), f"MaximumMessageSize read back as {got!r}"

    lam.add_permission(FunctionName=fn, StatementId="sns-topic-invoke",
                       Action="lambda:InvokeFunction", Principal="sns.amazonaws.com",
                       SourceArn=topic)
    sub = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    # The limit itself, on a topic with no subscriber, so nothing is delivered anywhere.
    at_limit = sns.publish(TopicArn=quiet, Message=_body(_RAISED_MAX, "at-limit"))
    assert at_limit.get("MessageId"), f"a {_RAISED_MAX}-byte publish returned {at_limit!r}"

    code, message = _refusal(
        lambda: sns.publish(TopicArn=topic, Message=_body(_RAISED_MAX + 1, "over-limit")))
    assert (code, message) == (
        "InvalidParameter",
        "Invalid parameter: Message too long",
    ), f"a {_RAISED_MAX + 1}-byte publish was refused with {code!r}: {message!r}"

    body = _body(_DELIVERED_SIZE, "delivered")
    sns.publish(TopicArn=topic, Message=body)
    want = {f"len-{_DELIVERED_SIZE}": hashlib.sha256(body.encode()).hexdigest()}

    deadline = time.monotonic() + DELIVERY_WAIT_S
    while True:
        seen = _size_tags(lam, fn_arn)
        if seen:
            break
        assert time.monotonic() < deadline, f"no SNS message reached the function in {DELIVERY_WAIT_S}s"
        time.sleep(3)
    assert seen == want, f"the function recorded {seen!r}, expected only {want!r}"

    deadline = time.monotonic() + METRIC_WAIT_S
    pause = 1.0
    while True:
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
        invocations = _sum(cw, "Invocations", fn, start, end)
        received = _sum(cw, "AsyncEventsReceived", fn, start, end)
        if received >= 1 and received == invocations - direct_invokes:
            break
        assert time.monotonic() < deadline, (
            f"after {METRIC_WAIT_S}s Invocations={invocations!r}, AsyncEventsReceived="
            f"{received!r}; expected the SNS delivery as an async event beside "
            f"{direct_invokes} direct invoke(s)"
        )
        # Back off: metric datapoints land about once a minute.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert _size_tags(lam, fn_arn) == want, (
        f"the function later recorded {_size_tags(lam, fn_arn)!r}, expected only {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
