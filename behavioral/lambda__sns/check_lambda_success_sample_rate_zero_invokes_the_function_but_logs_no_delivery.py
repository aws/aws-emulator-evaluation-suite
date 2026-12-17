"""lambda-success-sample-rate-zero-invokes-the-function-but-logs-no-delivery."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-success-sample-rate-zero-invokes-the-function-but-logs-no-delivery"
GROUP = "delivery-status-logging"
SERVICES = ["lambda", "sns"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_HANDLER = '''
import json


def handler(event, context):
    for record in event.get("Records", []):
        print(json.dumps({"seen": "sampled-record", "message_id": record["Sns"]["MessageId"],
                          "topic": record["Sns"]["TopicArn"]}))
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


def _bounded(ctx, budget_s: float) -> float:
    """A monotonic deadline ``budget_s`` away, kept inside the check's remaining time."""
    left = ctx.time_left()
    return time.monotonic() + (budget_s if left is None else min(budget_s, left - 60))


def _lines(logs, group: str, needle: str) -> list[dict]:
    """JSON log lines in ``group`` that mention ``needle``; empty while the group is absent."""
    out, token = [], None
    while True:
        kwargs = {"logGroupName": group, "filterPattern": f'"{needle}"'}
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
            if text.startswith("{"):
                out.append(json.loads(text))
        token = page.get("nextToken")
        if not token:
            return out


def _invoked(logs, fn_group: str, message_id: str) -> list[dict]:
    return [r for r in _lines(logs, fn_group, message_id) if r.get("seen") == "sampled-record"]


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _role(ctx, iam, prefix: str, service: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name, Tags=_TAG,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _topic(ctx, sns, name: str, feedback_role: str, rate: str) -> str:
    """Create a topic logging Lambda successes through ``feedback_role`` at ``rate`` percent,
    retrying the iam:PassRole refusal a just-created role draws until it propagates."""
    for attempt in range(10):
        try:
            arn = sns.create_topic(Name=name, Tags=_TAG, Attributes={
                "LambdaSuccessFeedbackRoleArn": feedback_role,
                "LambdaSuccessFeedbackSampleRate": rate})["TopicArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthorizationError" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _first_logged(ctx, sns, logs, topic: str, group: str, budget_s: float) -> tuple[dict, list]:
    """Publish to ``topic`` every 10 s until one of those messages has a delivery record in
    ``group``; a new feedback role or rate takes effect after an unreported delay."""
    deadline = _bounded(ctx, budget_s)
    sent: list[str] = []
    last = 0.0
    while True:
        if len(sent) < 12 and (not sent or time.monotonic() - last >= 10):
            sent.append(sns.publish(TopicArn=topic, Message="probe")["MessageId"])
            last = time.monotonic()
        for mid in sent:
            records = _lines(logs, group, mid)
            if records:
                return records[0], sent
        if time.monotonic() > deadline:
            raise AssertionError(
                f"none of {len(sent)} message(s) published at sample rate 100 was logged "
                f"within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "concern:metrics",
      "dp:api", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """At LambdaSuccessFeedbackSampleRate 0 SNS still invokes the subscribed function but writes no
    success record, while a rate-100 twin logs the same instant's delivery; raising the rate to
    100 then logs that topic's next delivery to the function.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/msg-status-sdk.html
    """
    iam, lam, sns, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("sns"),
                           ctx.client("logs"))

    exec_role, exec_arn = _role(ctx, iam, "sim2real-xsvc-fbrate-exec-", "lambda.amazonaws.com")
    iam.attach_role_policy(RoleName=exec_role, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=exec_role, PolicyArn=_EXEC_POLICY), "NoSuchEntity"))

    feedback_role, feedback_arn = _role(ctx, iam, "sim2real-xsvc-fbrate-sns-", "sns.amazonaws.com")
    partition = feedback_arn.split(":")[1]
    iam.put_role_policy(RoleName=feedback_role, PolicyName="delivery-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                       "logs:PutMetricFilter", "logs:PutRetentionPolicy"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=feedback_role, PolicyName="delivery-logs"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-fbrate-fn-")
    fn_group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, fn_group))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=exec_arn,
                Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    full_name = ctx.unique_name("sim2real-xsvc-fbrate-full-")
    zero_name = ctx.unique_name("sim2real-xsvc-fbrate-zero-")
    full_group = f"sns/{ctx.region}/{ctx.account}/{full_name}"
    zero_group = f"sns/{ctx.region}/{ctx.account}/{zero_name}"
    # SNS creates these groups itself and may write after the topics are gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, full_group))
    ctx.on_cleanup(lambda: _reap_log_group(logs, zero_group))
    full = _topic(ctx, sns, full_name, feedback_arn, "100")
    zero = _topic(ctx, sns, zero_name, feedback_arn, "0")
    rate = sns.get_topic_attributes(TopicArn=zero)["Attributes"]["LambdaSuccessFeedbackSampleRate"]
    assert rate == "0", f"the sampled-out topic reads back rate {rate!r}"

    for sid, topic in (("from-full", full), ("from-zero", zero)):
        lam.add_permission(FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
                           Principal="sns.amazonaws.com", SourceArn=topic)
        sub = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    # The rate-100 twin proves the feedback role writes records before anything is graded.
    _, full_probes = _first_logged(ctx, sns, logs, full, full_group, 300)

    zero_id = sns.publish(TopicArn=zero, Message="sampled out")["MessageId"]
    full_id = sns.publish(TopicArn=full, Message="sampled in")["MessageId"]
    start = time.monotonic()
    deadline = _bounded(ctx, 180)
    while not _lines(logs, full_group, full_id):
        assert time.monotonic() < deadline, "the rate-100 topic's delivery was never logged"
        time.sleep(2)
    latency = time.monotonic() - start
    record = _lines(logs, full_group, full_id)[0]
    assert (record["status"], record["delivery"]["destination"], record["delivery"]["statusCode"]) == (
        "SUCCESS", fn_arn, 202), (
        f"the rate-100 record reads status={record['status']!r} "
        f"code={record['delivery']['statusCode']!r}")

    while not (_invoked(logs, fn_group, zero_id) and _invoked(logs, fn_group, full_id)):
        assert time.monotonic() < deadline, (
            "the function did not receive both messages: "
            f"zero={bool(_invoked(logs, fn_group, zero_id))} "
            f"full={bool(_invoked(logs, fn_group, full_id))}")
        time.sleep(2)
    assert {r["topic"] for r in _invoked(logs, fn_group, zero_id)} == {zero}, (
        "the rate-0 message reached the function from another topic")

    window_end = time.monotonic() + max(10.0, 3.0 * latency)
    stray: list = []
    while time.monotonic() < window_end:
        stray += _lines(logs, zero_group, zero_id)
        time.sleep(2)
    assert stray == [], f"the rate-0 topic logged {len(stray)} success record(s): {stray!r}"

    sns.set_topic_attributes(TopicArn=zero, AttributeName="LambdaSuccessFeedbackSampleRate",
                             AttributeValue="100")
    rate = sns.get_topic_attributes(TopicArn=zero)["Attributes"]["LambdaSuccessFeedbackSampleRate"]
    assert rate == "100", f"the raised rate reads back {rate!r}"
    raised, zero_probes = _first_logged(ctx, sns, logs, zero, zero_group, 300)
    assert (raised["status"], raised["delivery"]["destination"]) == ("SUCCESS", fn_arn), (
        f"after raising the rate the record reads status={raised['status']!r}")
    assert _lines(logs, zero_group, zero_id) == [], (
        "the delivery made at rate 0 was logged once the rate was raised")

    # Every rate-100 message is logged before teardown, so no record lands after the reap.
    owed = [(full_group, m) for m in full_probes + [full_id]] + [(zero_group, m) for m in zero_probes]
    deadline = _bounded(ctx, 180)
    while owed:
        owed = [(g, m) for g, m in owed if not _lines(logs, g, m)]
        assert not owed or time.monotonic() < deadline, (
            f"{len(owed)} message(s) published at rate 100 were never logged")
        if owed:
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
