"""success-destination-record-reaches-only-the-rule-test-event-pattern-matches."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "success-destination-record-reaches-only-the-rule-test-event-pattern-matches"
GROUP = "eventing"
SERVICES = ["events", "lambda"]

_SUCCESS_TYPE = "Lambda Function Invocation Result - Success"

_EMITTER_SOURCE = (
    "def handler(event, context):\n"
    "    return {'marker': event['marker']}\n"
)

_RECORDER_SOURCE = (
    "import boto3\n"
    "\n"
    "def handler(event, context):\n"
    "    boto3.client('lambda').tag_resource(\n"
    "        Resource=context.invoked_function_arn, Tags={event['label']: event['value']})\n"
    "    return 'ok'\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_role(ctx, iam, name: str, statements: list) -> str:
    """A Lambda execution role carrying only the inline statements given."""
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
    iam.put_role_policy(
        RoleName=name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _retry_role(call):
    """Run ``call`` until a just-created role becomes usable, a bounded number of times."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _make_function(ctx, lam, logs, name: str, role_arn: str, source: str) -> str:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = _retry_role(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip(source)}, Timeout=30, Tags={"sim2real": CHECK},
    ))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _tags_of(lam, arn: str) -> dict:
    return lam.list_tags(Resource=arn)["Tags"]


def _tag_within(lam, arn: str, key: str, budget_s: float) -> tuple[float, str | None]:
    """(seconds, value) once the recorder carries tag ``key``; value None if it never did."""
    start = time.monotonic()
    while True:
        value = _tags_of(lam, arn).get(key)
        if value is not None or time.monotonic() - start > budget_s:
            return time.monotonic() - start, value
        time.sleep(2)


def _target(rule_label: str, recorder_arn: str) -> dict:
    return {
        "Id": "recorder",
        "Arn": recorder_arn,
        "InputTransformer": {
            "InputPathsMap": {
                "dt": "$.detail-type",
                "cond": "$.detail.requestContext.condition",
                "marker": "$.detail.responsePayload.marker",
            },
            "InputTemplate": '{"label": "' + rule_label + '", "value": "<dt>/<cond>/<marker>"}',
        },
    }


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A function's on-success record on a bus reaches the rule TestEventPattern says matches it,
    and is withheld from a rule on RetriesExhausted until that rule's pattern names Success.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_TestEventPattern.html
    """
    ev = ctx.client("events")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bus = ctx.unique_name("sim2real-xsvc-dest-bus-")
    bus_arn = ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    recorder = ctx.unique_name("sim2real-xsvc-rec-")
    own_arn = f"arn:*:lambda:{ctx.region}:{ctx.account}:function:{recorder}"
    recorder_role = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-recr-"), [
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": own_arn}])
    emitter_role = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-emtr-"), [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}])

    recorder_arn = _make_function(ctx, lam, logs, recorder, recorder_role, _RECORDER_SOURCE)
    emitter = ctx.unique_name("sim2real-xsvc-emit-")
    emitter_arn = _make_function(ctx, lam, logs, emitter, emitter_role, _EMITTER_SOURCE)
    _retry_role(lambda: lam.put_function_event_invoke_config(
        FunctionName=emitter, MaximumRetryAttempts=0,
        DestinationConfig={"OnSuccess": {"Destination": bus_arn}},
    ))

    marker = ctx.unique_name("m")
    success_pattern = {"source": ["lambda"], "detail-type": [_SUCCESS_TYPE],
                       "detail": {"responsePayload": {"marker": [marker]}}}
    exhausted_pattern = {"source": ["lambda"],
                         "detail": {"requestContext": {"condition": ["RetriesExhausted"]},
                                    "responsePayload": {"marker": [marker]}}}

    # The record as the guide documents it: the invocation record is the detail.
    sample = {
        "id": "7c1b5a3e-0000-4000-8000-000000000001", "account": ctx.account,
        "source": "lambda", "time": "2026-01-01T00:00:00Z", "region": ctx.region,
        "resources": [emitter_arn, bus_arn], "detail-type": _SUCCESS_TYPE,
        "detail": {"version": "1.0", "requestContext": {"condition": "Success",
                                                         "approximateInvokeCount": 1},
                   "requestPayload": {"marker": marker}, "responsePayload": {"marker": marker}},
    }
    verdicts = {
        label: ev.test_event_pattern(EventPattern=json.dumps(p), Event=json.dumps(sample))["Result"]
        for label, p in (("ok", success_pattern), ("ex", exhausted_pattern))
    }
    assert verdicts == {"ok": True, "ex": False}, (
        f"TestEventPattern verdicts on the documented success record were {verdicts!r}")

    rule_arns = {}
    rule_names = {}
    for label, pattern in (("ok", success_pattern), ("ex", exhausted_pattern)):
        rule = ctx.unique_name(f"sim2real-xsvc-{label}-")
        rule_arns[label] = ev.put_rule(
            Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
            Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
        ctx.on_cleanup(_teardown(lambda r=rule: ev.delete_rule(Name=r, EventBusName=bus),
                                 "ResourceNotFoundException"))
        lam.add_permission(
            FunctionName=recorder, StatementId=f"bus-{label}", Action="lambda:InvokeFunction",
            Principal="events.amazonaws.com", SourceArn=rule_arns[label])
        put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[_target(label, recorder_arn)])
        assert put["FailedEntryCount"] == 0, f"PutTargets refused: {put['FailedEntries']!r}"
        ctx.on_cleanup(_teardown(
            lambda r=rule: ev.remove_targets(Rule=r, EventBusName=bus, Ids=["recorder"]),
            "ResourceNotFoundException"))
        rule_names[label] = rule

    accepted = lam.invoke(FunctionName=emitter, InvocationType="Event",
                          Payload=json.dumps({"marker": marker}))["StatusCode"]
    assert accepted == 202, f"asynchronous invoke answered {accepted!r}, expected 202"

    latency, value = _tag_within(lam, recorder_arn, "ok", budget_s=180)
    assert value is not None, "the success rule delivered nothing to the recorder within 180s"
    assert value == f"{_SUCCESS_TYPE}/Success/{marker}", (
        f"the success rule delivered {value!r}, expected the success record for this invoke")

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        leaked = _tags_of(lam, recorder_arn).get("ex")
        assert leaked is None, f"the RetriesExhausted rule delivered the success record: {leaked!r}"
        time.sleep(2)

    # Re-pointing the withheld rule at Success proves its own wiring delivers. A rule update
    # applies to later events once it propagates, so fresh invokes are sent until one arrives.
    marker2 = ctx.unique_name("m")
    repointed = {"source": ["lambda"],
                 "detail": {"requestContext": {"condition": ["Success"]},
                            "responsePayload": {"marker": [{"prefix": marker2}]}}}
    sample["detail"]["responsePayload"] = {"marker": f"{marker2}-0"}
    verdict = ev.test_event_pattern(EventPattern=json.dumps(repointed),
                                    Event=json.dumps(sample))["Result"]
    assert verdict is True, f"TestEventPattern on the re-pointed pattern gave {verdict!r}"
    same_arn = ev.put_rule(Name=rule_names["ex"], EventBusName=bus,
                           EventPattern=json.dumps(repointed))["RuleArn"]
    assert same_arn == rule_arns["ex"], "re-putting the rule changed its ARN"

    sent = []
    value = None
    for attempt in range(8):
        sent.append(f"{_SUCCESS_TYPE}/Success/{marker2}-{attempt}")
        accepted = lam.invoke(FunctionName=emitter, InvocationType="Event",
                              Payload=json.dumps({"marker": f"{marker2}-{attempt}"}))["StatusCode"]
        assert accepted == 202, f"asynchronous invoke answered {accepted!r}, expected 202"
        _, value = _tag_within(lam, recorder_arn, "ex", budget_s=20)
        if value is not None:
            break
    assert value is not None, f"the re-pointed rule delivered none of {len(sent)} success records"
    assert value in sent, f"the re-pointed rule delivered {value!r}, not one of this run's records"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
