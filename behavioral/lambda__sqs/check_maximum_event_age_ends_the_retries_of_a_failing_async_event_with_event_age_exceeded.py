"""maximum-event-age-ends-the-retries-of-a-failing-async-event-with-event-age-exceeded."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maximum-event-age-ends-the-retries-of-a-failing-async-event-with-event-age-exceeded"
GROUP = "async-error-handling"
SERVICES = ["lambda", "sqs"]

# Every attempt is noted on a side queue under the function's name, then the handler raises.
_HANDLER = """
import json, os
import boto3

_sqs = boto3.client("sqs")

def handler(event, context):
    _sqs.send_message(
        QueueUrl=os.environ["ATTEMPTS_URL"],
        MessageBody=json.dumps({"fn": context.function_name, "rid": context.aws_request_id}),
    )
    raise ValueError("rejecting " + str(event.get("ref")))
"""

_RECORD_WAIT_S = 480.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_cap(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin so the wait fails by itself."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _queue(ctx, sqs, label: str) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _role(ctx, queue_arns: list[str]) -> str:
    """An execution role that may only send to ``queue_arns``; it writes no logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-agerole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-only"), "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _while_role_settles(call):
    """Run ``call``, retrying a bounded number of times while Lambda cannot yet use the new role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in err.get("Message", "")
                or "does not have permissions" in err.get("Message", ""))
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _function(ctx, lam, logs, role_arn: str, attempts_url: str, label: str) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    out = _while_role_settles(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"ATTEMPTS_URL": attempts_url}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=name).get("State") != "Active":
        assert time.monotonic() < deadline, f"function {name} never became Active"
        time.sleep(2)
    return {"name": name, "arn": out["FunctionArn"]}


def _receive_all(sqs, url: str) -> list[dict]:
    """One short receive of everything visible, deleting what it returns."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A failing async event outliving MaximumEventAgeInSeconds=60 is discarded before its retries run
    out: its on-failure record says EventAgeExceeded after at most two attempts, while a twin with no
    age limit and one retry runs twice and reports RetriesExhausted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    attempts = _queue(ctx, sqs, "tries")
    aged_dest = _queue(ctx, sqs, "aged")
    twin_dest = _queue(ctx, sqs, "twin")
    role_arn = _role(ctx, [attempts["arn"], aged_dest["arn"], twin_dest["arn"]])
    aged = _function(ctx, lam, logs, role_arn, attempts["url"], "agefn")
    twin = _function(ctx, lam, logs, role_arn, attempts["url"], "twinfn")

    # The second retry waits two minutes after the first, so at 60 s the age always runs out first.
    _while_role_settles(lambda: lam.put_function_event_invoke_config(
        FunctionName=aged["name"], MaximumRetryAttempts=2, MaximumEventAgeInSeconds=60,
        DestinationConfig={"OnFailure": {"Destination": aged_dest["arn"]}}))
    _while_role_settles(lambda: lam.put_function_event_invoke_config(
        FunctionName=twin["name"], MaximumRetryAttempts=1,
        DestinationConfig={"OnFailure": {"Destination": twin_dest["arn"]}}))
    stored = lam.get_function_event_invoke_config(FunctionName=aged["name"])
    assert (stored["MaximumEventAgeInSeconds"], stored["MaximumRetryAttempts"]) == (60, 2), (
        f"the aged function stores age {stored.get('MaximumEventAgeInSeconds')!r}, retries "
        f"{stored.get('MaximumRetryAttempts')!r}")

    sent = {}
    for fn in (aged, twin):
        payload = {"ref": ctx.unique_name("ref-")}
        resp = lam.invoke(FunctionName=fn["name"], InvocationType="Event",
                          Payload=json.dumps(payload).encode())
        assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}"
        sent[fn["name"]] = (payload, resp["ResponseMetadata"]["RequestId"])

    records = {aged["name"]: [], twin["name"]: []}
    tries: list[dict] = []
    deadline = time.monotonic() + _wait_cap(ctx, _RECORD_WAIT_S)
    while not (records[aged["name"]] and records[twin["name"]]):
        tries += _receive_all(sqs, attempts["url"])
        records[aged["name"]] += _receive_all(sqs, aged_dest["url"])
        records[twin["name"]] += _receive_all(sqs, twin_dest["url"])
        assert time.monotonic() < deadline, (
            f"on-failure records missing after {_RECORD_WAIT_S}s: "
            f"aged={len(records[aged['name']])} twin={len(records[twin['name']])}; attempts {tries!r}")
    tries += _receive_all(sqs, attempts["url"])

    for fn, condition in ((aged, "EventAgeExceeded"), (twin, "RetriesExhausted")):
        payload, request_id = sent[fn["name"]]
        got = records[fn["name"]]
        assert len(got) == 1, f"{fn['name']}: {len(got)} on-failure records for one event"
        rec = got[0]
        rc = rec["requestContext"]
        assert rc["condition"] == condition, (
            f"{fn['name']}: the on-failure record's condition is {rc['condition']!r}, "
            f"expected {condition!r}")
        assert rec["requestPayload"] == payload, f"record payload {rec['requestPayload']!r}"
        assert rc["requestId"] == request_id, "the record does not name the invoke's request id"
        assert rc["functionArn"] == f"{fn['arn']}:$LATEST", (
            f"record functionArn has the wrong shape: ends {rc['functionArn'].rsplit(':', 1)[-1]!r}")
        ran = [t for t in tries if t["fn"] == fn["name"]]
        assert {t["rid"] for t in ran} <= {request_id}, "attempts ran under another request id"
        if fn is aged:
            assert 1 <= len(ran) <= 2 and 1 <= rc["approximateInvokeCount"] <= 2, (
                f"the age limit must end the event before its third attempt; it ran {len(ran)} "
                f"time(s) and the record counts {rc['approximateInvokeCount']!r}")
        else:
            assert len(ran) >= 2 and rc["approximateInvokeCount"] == 2, (
                f"with one retry and no age limit the event runs twice; it ran {len(ran)} time(s) "
                f"and the record counts {rc['approximateInvokeCount']!r}")
            assert rec["responseContext"]["functionError"] == "Unhandled", (
                f"the exhausted record's responseContext is {rec['responseContext']!r}")
            assert rec["responsePayload"]["errorMessage"] == f"rejecting {payload['ref']}", (
                f"the exhausted record's responsePayload is {rec['responsePayload']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
