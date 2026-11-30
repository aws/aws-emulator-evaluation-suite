"""sns-delivery-to-lambda-is-metered-as-an-async-event."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-delivery-to-lambda-is-metered-as-an-async-event"
GROUP = "async-invocation"
SERVICES = ["cloudwatch", "lambda", "sns"]

_HANDLER = """
def handler(event, context):
    return {"records": len(event.get("Records", []))}
"""

_PUBLISHED = 2
# Lambda's per-function metrics reach CloudWatch a minute or more after the invocation.
METRIC_WAIT_S = 420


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


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _execution_role(ctx, iam, name: str) -> str:
    """A role Lambda may assume, with no permissions: the handler calls nothing."""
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
    return arn


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source()},
                Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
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


def _sum(cw, metric: str, fn: str, start, end) -> float:
    points = cw.get_metric_statistics(
        Namespace="AWS/Lambda", MetricName=metric,
        Dimensions=[{"Name": "FunctionName", "Value": fn}],
        StartTime=start, EndTime=end, Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(p["Sum"] for p in points)


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:metrics", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SNS invokes a subscribed function asynchronously: each delivery is metered as a received
    async event, while a direct RequestResponse invoke of the same function is not.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sns = ctx.client("sns")
    cw = ctx.client("cloudwatch")

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    role_arn = _execution_role(ctx, iam, ctx.unique_name("sim2real-xsvc-asyncrole-"))
    fn = ctx.unique_name("sim2real-xsvc-asyncfn-")
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    direct = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                        Payload=json.dumps({"Records": []}).encode())
    assert direct["StatusCode"] == 200, f"direct invoke returned {direct['StatusCode']!r}"
    body = json.loads(direct["Payload"].read())
    assert body == {"records": 0}, f"direct invoke returned {body!r}"

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-asynctopic-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    lam.add_permission(FunctionName=fn, StatementId="sns-topic-invoke",
                       Action="lambda:InvokeFunction", Principal="sns.amazonaws.com",
                       SourceArn=topic)
    sub = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    for i in range(_PUBLISHED):
        sns.publish(TopicArn=topic, Message=json.dumps({"n": i}))

    deadline = time.monotonic() + METRIC_WAIT_S
    pause = 1.0
    while True:
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
        invocations = _sum(cw, "Invocations", fn, start, end)
        received = _sum(cw, "AsyncEventsReceived", fn, start, end)
        # Every SNS delivery, duplicates included, adds one to both; the direct invoke to one.
        if invocations >= 1 + _PUBLISHED and received == invocations - 1:
            break
        assert time.monotonic() < deadline, (
            f"after {METRIC_WAIT_S}s Invocations={invocations!r} and AsyncEventsReceived="
            f"{received!r}; expected at least {1 + _PUBLISHED} invocations of which all but "
            f"the one direct invoke are received async events"
        )
        # Back off: metric datapoints land about once a minute.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)

    assert received >= _PUBLISHED, (
        f"AsyncEventsReceived={received!r}, fewer than the {_PUBLISHED} published messages"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
