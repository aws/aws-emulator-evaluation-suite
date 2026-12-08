"""event-invoke-config-put-reads-back-and-overwrite-drops-omitted."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-config-put-reads-back-and-overwrite-drops-omitted"
GROUP = "async-invocation"
SERVICES = ["lambda"]

# Every invocation fails, so each async event ends at the on-failure destination.
_CODE = "def handler(event, context):\n    raise ValueError('rejected by design')\n"
_ASSUME_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _wait_for(ctx, probe, what: str, cap_s: float = 600.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 90.0))
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"timed out waiting for {what}; last observation {last!r}")


def _queue(ctx, sqs, prefix: str) -> tuple:
    """A standard queue of the check's own: (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _role(ctx, queue_arns: list) -> str:
    """An execution role that may send only to the check's two queues."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eic-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="failure-queues", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="failure-queues"), "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read no longer finds it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("the deleted function was still readable after 30 reads")


def _function(ctx, lam, name: str, role_arn: str) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _CODE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    delay = 1.0
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Message"] != _ASSUME_NOT_READY or attempt == 10:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _put(lam, **kw) -> None:
    delay = 1.0
    for attempt in range(1, 11):
        try:
            lam.put_function_event_invoke_config(**kw)
            return
        except ClientError as exc:
            # Lambda checks the role may reach the destination; a fresh grant takes a moment.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _either(sqs, first_url: str, second_url: str):
    """``(queue, record)`` from whichever of the two queues holds a failure record, or None."""
    for queue, url in (("second", second_url), ("first", first_url)):
        rec = _one_record(sqs, url, wait_s=10)
        if rec is not None:
            return queue, rec
    return None


def _assert_defaulted_retries(rec: dict) -> None:
    """The record shows the default of one attempt and two retries, the overwrite having dropped 0."""
    context = rec["requestContext"]
    assert context["condition"] == "RetriesExhausted", f"condition was {context['condition']!r}"
    assert context["approximateInvokeCount"] == 3, (
        f"with the retry count dropped the event ran {context['approximateInvokeCount']!r} times, "
        "expected the default of one attempt and two retries"
    )


def _quiet_for(sqs, url: str, window_s: float) -> list:
    """Every on-failure record ``url`` receives within ``window_s`` seconds."""
    seen = []
    end = time.monotonic() + window_s
    while time.monotonic() < end:
        wait = int(max(1, min(20, end - time.monotonic())))
        rec = _one_record(sqs, url, wait_s=wait)
        if rec is not None:
            seen.append(rec)
    return seen


def _one_record(sqs, url: str, wait_s: int = 10):
    """The body of one on-failure record from ``url``, deleted once read, or None."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=wait_s)
    msgs = got.get("Messages", [])
    if not msgs:
        return None
    sqs.delete_message(QueueUrl=url, ReceiptHandle=msgs[0]["ReceiptHandle"])
    return json.loads(msgs[0]["Body"])


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """GetFunctionEventInvokeConfig returns what PutFunctionEventInvokeConfig set, and a failed
    async event obeys it; a later put naming only a new destination replaces the whole
    configuration, so the omitted retry count reverts to two retries and only the new queue hears.
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    first_url, first_arn = _queue(ctx, sqs, "sim2real-eic-qa-")
    second_url, second_arn = _queue(ctx, sqs, "sim2real-eic-qb-")
    role_arn = _role(ctx, [first_arn, second_arn])
    fn = ctx.unique_name("sim2real-eic-fn-")
    _function(ctx, lam, fn, role_arn)
    latest = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:$LATEST"

    to_first = {"OnFailure": {"Destination": first_arn}}
    _put(lam, FunctionName=fn, MaximumRetryAttempts=0, MaximumEventAgeInSeconds=3600,
         DestinationConfig=to_first)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    first = lam.get_function_event_invoke_config(FunctionName=fn)
    assert first["MaximumRetryAttempts"] == 0, f"MaximumRetryAttempts read back {first['MaximumRetryAttempts']!r}"
    assert first["MaximumEventAgeInSeconds"] == 3600, (
        f"MaximumEventAgeInSeconds read back {first.get('MaximumEventAgeInSeconds')!r}"
    )
    assert first["DestinationConfig"].get("OnFailure") == to_first["OnFailure"], (
        "the on-failure destination did not read back as the first queue"
    )
    assert first["FunctionArn"] == latest, "an unqualified put did not configure $LATEST"

    sent_at = time.monotonic()
    sent = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps({"leg": 1}).encode())
    assert sent["StatusCode"] == 202, f"the async invoke answered {sent['StatusCode']!r}"
    rec = _wait_for(ctx, lambda: _one_record(sqs, first_url), "the first failure record")
    # One failed attempt with no retries: invoke to record is the destination's delivery latency.
    latency_s = time.monotonic() - sent_at
    context = rec["requestContext"]
    assert rec["requestPayload"] == {"leg": 1}, f"the first queue got payload {rec['requestPayload']!r}"
    assert context["condition"] == "RetriesExhausted", f"condition was {context['condition']!r}"
    assert context["approximateInvokeCount"] == 1, (
        f"with no retries the event ran {context['approximateInvokeCount']!r} times"
    )

    to_second = {"OnFailure": {"Destination": second_arn}}
    _put(lam, FunctionName=fn, DestinationConfig=to_second)

    def overwritten():
        now = lam.get_function_event_invoke_config(FunctionName=fn)
        return now if now["DestinationConfig"].get("OnFailure") == to_second["OnFailure"] else None

    second = _wait_for(ctx, overwritten, "the overwrite to read back", cap_s=60.0)
    assert "MaximumRetryAttempts" not in second, (
        f"an omitted retry count survived the overwrite as {second['MaximumRetryAttempts']!r}"
    )
    assert "MaximumEventAgeInSeconds" not in second, (
        f"an omitted event age survived the overwrite as {second['MaximumEventAgeInSeconds']!r}"
    )
    assert second["DestinationConfig"].get("OnFailure") == to_second["OnFailure"], (
        "the on-failure destination did not move to the second queue"
    )
    assert second["FunctionArn"] == latest, "the overwrite moved to another function"

    # The async queue can route events by the replaced configuration for a while after the
    # overwrite reads back; each such event must match that configuration exactly.
    gap = 2.0
    for probe in range(1, 9):
        payload = {"leg": 2, "probe": probe}
        sent = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps(payload).encode())
        assert sent["StatusCode"] == 202, f"the async invoke answered {sent['StatusCode']!r}"
        queue, rec = _wait_for(ctx, lambda: _either(sqs, first_url, second_url),
                               f"a failure record for probe {probe}")
        assert rec["requestPayload"] == payload, f"the {queue} queue got payload {rec['requestPayload']!r}"
        if queue == "second":
            break
        stale = rec["requestContext"]
        assert (stale["condition"], stale["approximateInvokeCount"]) == ("RetriesExhausted", 1), (
            f"a record still routed to the first queue does not match the first configuration: {stale!r}"
        )
        time.sleep(gap)
        gap = min(gap * 2, 60.0)
    else:
        raise AssertionError("eight events after the overwrite all followed the replaced configuration")
    _assert_defaulted_retries(rec)

    # Once one event follows the overwrite, the next one does too.
    payload = {"leg": 3}
    sent = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps(payload).encode())
    assert sent["StatusCode"] == 202, f"the async invoke answered {sent['StatusCode']!r}"
    rec = _wait_for(ctx, lambda: _either(sqs, first_url, second_url),
                    "a failure record for the event after the overwrite took effect")
    assert rec[0] == "second", f"after the overwrite took effect an event went to the {rec[0]} queue"
    assert rec[1]["requestPayload"] == payload, f"the second queue got payload {rec[1]['requestPayload']!r}"
    _assert_defaulted_retries(rec[1])

    # The replaced destination stays silent for three times the latency it showed on the first leg.
    strays = _quiet_for(sqs, first_url, max(20.0, 3 * latency_s))
    assert strays == [], f"the replaced destination still received {len(strays)} record(s)"
    depth = sqs.get_queue_attributes(
        QueueUrl=first_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the replaced destination holds messages: {depth!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
