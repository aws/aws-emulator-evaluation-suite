"""timed-out-rule-invocation-lands-on-failure-and-never-on-success."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "timed-out-rule-invocation-lands-on-failure-and-never-on-success"
GROUP = "delivery-failure"
SERVICES = ["events", "lambda", "sqs"]

_SOURCE = "sim2real.jobs"
_TIMEOUT_S = 3
_SLEEP_S = 20

_CODE = r'''
import time


def handler(event, context):
    job = event["detail"]["job"]
    if event["detail"]["pace"] == "slow":
        time.sleep(SLEEP_S)
    return {"job": job}
'''.replace("SLEEP_S", str(_SLEEP_S))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _drain(sqs, url: str) -> list[dict]:
    """Receive, parse and delete whatever the queue holds right now."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _first(sqs, url: str, *, budget_s: float, what: str) -> list[dict]:
    """The records ``url`` yields first; raise if nothing comes."""
    start = time.monotonic()
    while True:
        got = _drain(sqs, url)
        if got:
            return got
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what}: nothing arrived in {budget_s:.0f}s")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _CODE)
    return buf.getvalue()


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule-invoked function that outruns its timeout reaches only its OnFailure queue, with the
    event and a timed-out error, while a quick twin event in the same batch reaches OnSuccess.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    events = ctx.client("events")
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tag = {"sim2real": CHECK}

    queues = {}
    for leg in ("ok", "failed"):
        qname = ctx.unique_name(f"sim2real-xsvc-to-{leg}-")
        url = sqs.create_queue(QueueName=qname, tags=tag)["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[leg] = (url, arn)

    role_name = ctx.unique_name("sim2real-xsvc-to-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="send-results",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage",
            "Resource": [queues["ok"][1], queues["failed"][1]]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send-results"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-to-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=_TIMEOUT_S, Tags=tag,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role IAM has just created can be refused as not assumable until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for attempt in range(10):
        try:
            lam.put_function_event_invoke_config(
                FunctionName=fn, MaximumRetryAttempts=0,
                DestinationConfig={"OnSuccess": {"Destination": queues["ok"][1]},
                                   "OnFailure": {"Destination": queues["failed"][1]}},
            )
            break
        except ClientError as exc:
            # The destination permission check reads the role policy, which propagates late.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    bus = ctx.unique_name("sim2real-xsvc-to-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-to-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps({"source": [_SOURCE]}),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="bus-rule", Action="lambda:InvokeFunction",
                       Principal="events.amazonaws.com", SourceArn=rule_arn)
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "fn", "Arn": fn_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["fn"]),
                             "ResourceNotFoundException"))

    suffix = ctx.unique_name("")[-6:]
    quick, slow = f"quick-{suffix}", f"slow-{suffix}"
    sent_at = time.monotonic()
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": _SOURCE, "DetailType": "JobQueued",
         "Detail": json.dumps({"job": job, "pace": pace})}
        for job, pace in ((quick, "fast"), (slow, "slow"))])
    assert sent["FailedEntryCount"] == 0, f"PutEvents rejected an entry: {sent['Entries']!r}"
    slow_id = sent["Entries"][1]["EventId"]

    ok = _first(sqs, queues["ok"][0], budget_s=300, what="OnSuccess record of the quick job")
    assert [r["requestPayload"]["detail"]["job"] for r in ok] == [quick], (
        f"OnSuccess received jobs {[r['requestPayload']['detail']['job'] for r in ok]!r}, want [{quick!r}]")
    assert ok[0]["responsePayload"] == {"job": quick}, f"quick job returned {ok[0]['responsePayload']!r}"

    failed = _first(sqs, queues["failed"][0], budget_s=300, what="OnFailure record of the slow job")
    assert len(failed) == 1, f"OnFailure received {len(failed)} records, want 1: {failed!r}"
    rec = failed[0]
    assert (rec["requestPayload"]["id"], rec["requestPayload"]["detail"]) == (
        slow_id, {"job": slow, "pace": "slow"}), f"OnFailure payload is {rec['requestPayload']!r}"
    got = (rec["requestContext"]["condition"], rec["responseContext"]["functionError"])
    assert got == ("RetriesExhausted", "Unhandled"), (
        f"OnFailure (condition, functionError) is {got!r}")
    message = rec["responsePayload"]["errorMessage"]
    want = (f"RequestId: {rec['requestContext']['requestId']} "
            f"Error: Task timed out after {_TIMEOUT_S}.00 seconds")
    assert message == want, f"timed-out errorMessage is {message!r}, want {want!r}"

    # Hold both queues past the slow handler's full sleep, counted from the send, plus slack, so a
    # target that let the timed-out invocation run on and report success is seen doing so.
    late = []
    deadline = max(sent_at + _SLEEP_S + 30.0, time.monotonic() + 15.0)
    while time.monotonic() < deadline:
        late.extend(_drain(sqs, queues["ok"][0]) + _drain(sqs, queues["failed"][0]))
    assert late == [], f"{len(late)} extra destination record(s) arrived: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
