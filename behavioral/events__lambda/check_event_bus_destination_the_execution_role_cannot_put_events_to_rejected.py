"""event-bus-destination-the-execution-role-cannot-put-events-to-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-bus-destination-the-execution-role-cannot-put-events-to-rejected"
GROUP = "permissions"
SERVICES = ["events", "lambda"]

_EMITTER_SOURCE = (
    "def handler(event, context):\n"
    "    return {'marker': event['marker']}\n"
)

_RECORDER_SOURCE = (
    "import boto3\n"
    "\n"
    "def handler(event, context):\n"
    "    boto3.client('lambda').tag_resource(\n"
    "        Resource=context.invoked_function_arn, Tags={'seen': event['marker']})\n"
    "    return 'ok'\n"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call expected to be refused; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Lambda refuses an on-success event-bus destination its execution role may not PutEvents to,
    keeps the destination it had, and accepts and delivers to that bus once the role is granted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    ev = ctx.client("events")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    buses = {}
    for label in ("granted", "withheld"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        buses[label] = ev.create_event_bus(
            Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
        ctx.on_cleanup(_teardown(lambda n=name: ev.delete_event_bus(Name=n),
                                 "ResourceNotFoundException"))
    withheld_bus = buses["withheld"].split("/")[-1]

    recorder = ctx.unique_name("sim2real-xsvc-rec-")
    own_arn = f"arn:*:lambda:{ctx.region}:{ctx.account}:function:{recorder}"
    recorder_role = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-recr-"), [
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": own_arn}])
    emitter_role_name = ctx.unique_name("sim2real-xsvc-emtr-")
    emitter_role = _make_role(ctx, iam, emitter_role_name, [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": buses["granted"]}])

    recorder_arn = _make_function(ctx, lam, logs, recorder, recorder_role, _RECORDER_SOURCE)
    emitter = ctx.unique_name("sim2real-xsvc-emit-")
    _make_function(ctx, lam, logs, emitter, emitter_role, _EMITTER_SOURCE)

    # Positive control: the bus the role may write to is accepted.
    _retry_role(lambda: lam.put_function_event_invoke_config(
        FunctionName=emitter, MaximumRetryAttempts=0,
        DestinationConfig={"OnSuccess": {"Destination": buses["granted"]}}))

    code, message = _refusal(lambda: lam.put_function_event_invoke_config(
        FunctionName=emitter, MaximumRetryAttempts=0,
        DestinationConfig={"OnSuccess": {"Destination": buses["withheld"]}}))
    assert code == "InvalidParameterValueException", (
        f"refusing the withheld bus answered {code!r}, expected InvalidParameterValueException")
    prefix = "The function execution role does not have permissions to call PutEvents on arn:"
    suffix = f":event-bus/{withheld_bus}"
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"refusing the withheld bus answered message of {len(message)} characters, expected "
        f"{prefix!r} followed by the withheld bus's ARN")

    kept = lam.get_function_event_invoke_config(FunctionName=emitter)
    kept_dest = kept["DestinationConfig"]["OnSuccess"].get("Destination")
    assert kept_dest == buses["granted"], (
        f"after the refusal the on-success destination is "
        f"{'the withheld bus' if kept_dest == buses['withheld'] else repr(kept_dest)}, "
        f"expected the granted bus")

    # Widening the role's own inline policy keeps its removal after the function's delete.
    iam.put_role_policy(
        RoleName=emitter_role_name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "events:PutEvents",
             "Resource": [buses["granted"], buses["withheld"]]}]}))
    _retry_role(lambda: lam.put_function_event_invoke_config(
        FunctionName=emitter, MaximumRetryAttempts=0,
        DestinationConfig={"OnSuccess": {"Destination": buses["withheld"]}}))
    moved = lam.get_function_event_invoke_config(FunctionName=emitter)
    assert moved["DestinationConfig"]["OnSuccess"].get("Destination") == buses["withheld"], (
        "once granted, the on-success destination did not move to the withheld bus")

    marker = ctx.unique_name("m")
    rule = ctx.unique_name("sim2real-xsvc-rec-rule-")
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=withheld_bus,
        EventPattern=json.dumps({"source": ["lambda"],
                                 "detail": {"responsePayload": {"marker": [marker]}}}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=withheld_bus),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=recorder, StatementId="bus-rule",
                       Action="lambda:InvokeFunction", Principal="events.amazonaws.com",
                       SourceArn=rule_arn)
    put = ev.put_targets(Rule=rule, EventBusName=withheld_bus, Targets=[{
        "Id": "recorder", "Arn": recorder_arn,
        "InputTransformer": {"InputPathsMap": {"marker": "$.detail.responsePayload.marker"},
                             "InputTemplate": '{"marker": <marker>}'}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(
        Rule=rule, EventBusName=withheld_bus, Ids=["recorder"]), "ResourceNotFoundException"))

    accepted = lam.invoke(FunctionName=emitter, InvocationType="Event",
                          Payload=json.dumps({"marker": marker}))["StatusCode"]
    assert accepted == 202, f"asynchronous invoke answered {accepted!r}, expected 202"
    _, seen = _tag_within(lam, recorder_arn, "seen", budget_s=180)
    assert seen == marker, (
        f"the once-withheld bus delivered {seen!r} to its rule's function, expected this marker")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
