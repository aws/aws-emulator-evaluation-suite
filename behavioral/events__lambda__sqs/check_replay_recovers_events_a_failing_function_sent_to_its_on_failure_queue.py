"""replay-recovers-events-a-failing-function-sent-to-its-on-failure-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replay-recovers-events-a-failing-function-sent-to-its-on-failure-queue"
GROUP = "archive-replay"
SERVICES = ["events", "lambda", "sqs"]

_SOURCE = "sim2real.orders"

_CODE = r'''
import os


def handler(event, context):
    order = event["detail"]["order"]
    if os.environ["ORDER_MODE"] == "reject":
        raise ValueError("order " + order + " refused")
    return {"order": order, "replay": event.get("replay-name")}
'''


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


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


def _wait(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``, backing off from 1 s to 15 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _drain(sqs, url: str) -> list[dict]:
    """Receive, parse and delete whatever the queue holds right now."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _collect(sqs, url: str, want: int, *, budget_s: float, what: str) -> list[dict]:
    """Drain ``url`` until it has yielded ``want`` records; raise naming what arrived."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while len(seen) < want:
        seen.extend(_drain(sqs, url))
        if len(seen) < want and time.monotonic() > deadline:
            raise AssertionError(f"{what}: {len(seen)} of {want} records in {budget_s:.0f}s: {seen!r}")
    return seen


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _CODE)
    return buf.getvalue()


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Events whose function threw land in its OnFailure queue; replaying the bus archive after the
    fix re-invokes it with each event's detail plus replay-name, and nothing new is dead-lettered.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-archive.html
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
        qname = ctx.unique_name(f"sim2real-xsvc-rr-{leg}-")
        url = sqs.create_queue(QueueName=qname, tags=tag)["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[leg] = (url, arn)

    role_name = ctx.unique_name("sim2real-xsvc-rr-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="destinations",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage",
            "Resource": [queues["ok"][1], queues["failed"][1]]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="destinations"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-rr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Tags=tag,
                Environment={"Variables": {"ORDER_MODE": "reject"}},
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

    bus = ctx.unique_name("sim2real-xsvc-rr-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    archive = ctx.unique_name("sim2real-xsvc-rr-ar-")
    archive_arn = events.create_archive(
        ArchiveName=archive, EventSourceArn=bus_arn,
        EventPattern=json.dumps({"source": [_SOURCE]}), RetentionDays=1,
    )["ArchiveArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_archive(ArchiveName=archive), "ResourceNotFoundException"))
    enabled = _wait(lambda: events.describe_archive(ArchiveName=archive),
                    lambda a: a["State"] in ("ENABLED", "CREATE_FAILED"),
                    budget_s=120, what=f"archive {archive} settling")
    assert enabled["State"] == "ENABLED", f"archive settled at {enabled['State']!r}, expected 'ENABLED'"

    rule = ctx.unique_name("sim2real-xsvc-rr-rule-")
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

    window_open = datetime.now(timezone.utc) - timedelta(seconds=5)
    orders = [f"o-{i}-{ctx.unique_name('')[-6:]}" for i in range(2)]
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": _SOURCE, "DetailType": "OrderPlaced",
         "Detail": json.dumps({"order": o})} for o in orders])
    assert sent["FailedEntryCount"] == 0, f"PutEvents rejected an entry: {sent['Entries']!r}"
    original_ids = {o: e["EventId"] for o, e in zip(orders, sent["Entries"])}

    failed = _collect(sqs, queues["failed"][0], 2, budget_s=300, what="OnFailure records")
    assert len(failed) == 2, f"OnFailure received {len(failed)} records, want 2: {failed!r}"
    by_order = {r["requestPayload"]["detail"]["order"]: r for r in failed}
    assert set(by_order) == set(orders), f"OnFailure records name orders {sorted(by_order)}, sent {orders}"
    for order, rec in by_order.items():
        got = (rec["requestContext"]["condition"], rec["responseContext"]["functionError"])
        assert got == ("RetriesExhausted", "Unhandled"), (
            f"OnFailure record for {order} carries (condition, functionError)={got!r}")
        err = (rec["responsePayload"]["errorType"], rec["responsePayload"]["errorMessage"])
        assert err == ("ValueError", f"order {order} refused"), f"OnFailure error for {order} is {err!r}"
        assert rec["requestPayload"]["id"] == original_ids[order], (
            f"OnFailure payload id for {order} differs from the PutEvents EventId")
        assert "replay-name" not in rec["requestPayload"], (
            f"an original delivery carries replay-name: {rec['requestPayload']!r}")
    # Both failures have already been recorded, so a success record for either would be due by now;
    # hold the OnSuccess queue under watch for a settle window before the function is fixed.
    stray = []
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        stray.extend(_drain(sqs, queues["ok"][0]))
    assert stray == [], f"{len(stray)} throwing invocation(s) reached the OnSuccess queue: {stray!r}"

    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": {"ORDER_MODE": "accept"}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _wait(lambda: events.describe_archive(ArchiveName=archive),
          lambda a: a.get("EventCount", 0) >= 2,
          budget_s=min(900.0, _wait_budget(ctx, 300)), what=f"archive {archive} holding both events")
    window_close = datetime.now(timezone.utc)

    replay = ctx.unique_name("sim2real-xsvc-rr-rp-")
    events.start_replay(ReplayName=replay, EventSourceArn=archive_arn,
                        EventStartTime=window_open, EventEndTime=window_close,
                        Destination={"Arn": bus_arn})
    settled = _wait(lambda: events.describe_replay(ReplayName=replay),
                    lambda r: r["State"] in ("COMPLETED", "FAILED", "CANCELLED"),
                    budget_s=min(600.0, _wait_budget(ctx, 200)), what=f"replay {replay} finishing")
    assert settled["State"] == "COMPLETED", (
        f"replay settled at {settled['State']!r} ({settled.get('StateReason')!r}), expected 'COMPLETED'")

    ok = _collect(sqs, queues["ok"][0], 2, budget_s=300, what="OnSuccess records after the replay")
    assert len(ok) == 2, f"OnSuccess received {len(ok)} records after the replay, want 2: {ok!r}"
    named = sorted(r["requestPayload"]["detail"]["order"] for r in ok)
    assert named == sorted(orders), f"OnSuccess records name orders {named}, sent {sorted(orders)}"
    for rec in ok:
        order = rec["requestPayload"]["detail"]["order"]
        assert rec["requestContext"]["condition"] == "Success", (
            f"replayed {order} ended with condition {rec['requestContext']['condition']!r}")
        assert rec["requestPayload"].get("replay-name") == replay, (
            f"replayed {order} carries replay-name {rec['requestPayload'].get('replay-name')!r}")
        assert rec["responsePayload"] == {"order": order, "replay": replay}, (
            f"the fixed function returned {rec['responsePayload']!r} for {order}")
        assert (rec["requestPayload"]["source"], rec["requestPayload"]["detail-type"]) == (
            _SOURCE, "OrderPlaced"), f"replayed envelope changed: {rec['requestPayload']!r}"

    late = []
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        late.extend(_drain(sqs, queues["failed"][0]) + _drain(sqs, queues["ok"][0]))
    assert late == [], f"{len(late)} extra destination record(s) after the replay: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
