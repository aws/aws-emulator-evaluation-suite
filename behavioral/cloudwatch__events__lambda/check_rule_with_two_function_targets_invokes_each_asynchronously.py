"""rule-with-two-function-targets-invokes-each-asynchronously."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-with-two-function-targets-invokes-each-asynchronously"
GROUP = "eventing"
SERVICES = ["cloudwatch", "events", "lambda"]

_METRIC_WAIT_S = 420.0
_HANDLER = "def handler(event, context):\n    return {'seen': event.get('id')}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, tag: dict) -> str:
    """Create the function, retrying only while the new role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_source()}, Timeout=10, MemorySize=128, Tags=tag,
            )
            return resp["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _metric_sum(cw, metric: str, function: str, start: datetime.datetime) -> float:
    stats = cw.get_metric_statistics(
        Namespace="AWS/Lambda", MetricName=metric,
        Dimensions=[{"Name": "FunctionName", "Value": function}],
        StartTime=start, EndTime=datetime.datetime.now(datetime.timezone.utc)
        + datetime.timedelta(minutes=2),
        Period=60, Statistics=["Sum"],
    )
    return sum(p["Sum"] for p in stats["Datapoints"])


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One matching event on a rule with two function targets invokes both functions, and each
    invocation is an asynchronous one: Lambda meters AsyncEventsReceived for every target.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    cw = ctx.client("cloudwatch")
    tag = {"sim2real": CHECK}

    role = ctx.unique_name("sim2real-xsvc-fanrole-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    functions = []
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-xsvc-fan-{label}-")
        arn = _create_function(lam, name, role_arn, tag)
        ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
        functions.append((name, arn))
    for name, _ in functions:
        lam.get_waiter("function_active_v2").wait(
            FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bus = ctx.unique_name("sim2real-xsvc-fanbus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    source = "sim2real.fanout"
    rule = ctx.unique_name("sim2real-xsvc-fanrule-")
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [source], "detail-type": ["fan-out probe"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    for name, _ in functions:
        lam.add_permission(
            FunctionName=name, StatementId="allow-own-rule", Action="lambda:InvokeFunction",
            Principal="events.amazonaws.com", SourceArn=rule_arn,
        )

    target_ids = ["first-fn", "second-fn"]
    put = ev.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": tid, "Arn": arn} for tid, (_, arn) in zip(target_ids, functions)],
    )
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=target_ids),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused a function target: {put['FailedEntries']!r}"

    listed = {t["Id"]: t["Arn"] for t in ev.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]}
    expected = {tid: arn for tid, (_, arn) in zip(target_ids, functions)}
    assert listed == expected, f"rule targets were {listed!r}, expected {expected!r}"

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    sent = ev.put_events(Entries=[{
        "EventBusName": bus, "Source": source, "DetailType": "fan-out probe",
        "Detail": json.dumps({"marker": ctx.unique_name("m-")}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"

    want = [(metric, name) for name, _ in functions for metric in ("AsyncEventsReceived", "Invocations")]
    sums: dict = {}
    deadline = time.monotonic() + _METRIC_WAIT_S
    pause = 1.0
    # Lambda publishes its per-function metrics at one-minute resolution, a few minutes behind.
    while True:
        sums = {(m, n): _metric_sum(cw, m, n, start) for m, n in want}
        if all(v >= 1 for v in sums.values()) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    for (metric, name), total in sums.items():
        label = "first" if name == functions[0][0] else "second"
        assert total >= 1, (
            f"the {label} function target metered {metric} Sum={total!r} after one matching event; "
            f"expected at least 1 (all sums: {[(m, v) for (m, _), v in sums.items()]!r})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
