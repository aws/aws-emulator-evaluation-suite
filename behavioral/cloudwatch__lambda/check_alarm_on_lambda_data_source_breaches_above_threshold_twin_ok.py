"""alarm-on-lambda-data-source-breaches-above-threshold-twin-ok."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-on-lambda-data-source-breaches-above-threshold-twin-ok"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_PERIOD = 60
_LEVEL = 80

# The connector serves one flat series at the level named by its second argument, one point per
# requested period, and logs every event it is handed.
_CONNECTOR = '''
import json

def handler(event, context):
    print(json.dumps({"connector_event": event}))
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "unsupported event"}}
    req = event["GetMetricDataRequest"]
    first, last, step = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    stamps = list(range(first, last, step))
    level = float(req["Arguments"][1])
    return {"MetricDataResults": [{"StatusCode": "Complete", "Label": str(req["Arguments"][0]),
                                   "Timestamps": stamps, "Values": [level] * len(stamps)}]}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=150.0):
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


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("connector.py", source)
    return buf.getvalue()


def _connector(ctx, iam, lam, logs, name):
    """The connector function, invocable by CloudWatch's data source principal for this account."""
    role = ctx.unique_name("sim2real-xsvc-cwds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*",
        }]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="connector.handler", Code={"ZipFile": _zip(_CONNECTOR)},
                                Timeout=5, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is refused until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=name, StatementId="cloudwatch-data-source",
                       Action="lambda:InvokeFunction",
                       Principal="lambda.datasource.cloudwatch.amazonaws.com",
                       SourceAccount=ctx.account)
    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=name).get("State") != "Active":
        if time.monotonic() > deadline:
            raise AssertionError(f"connector {name} never became Active")
        time.sleep(2)


def _alarm(ctx, cw, name, connector, threshold):
    cw.put_metric_alarm(
        AlarmName=name, ComparisonOperator="GreaterThanThreshold", Threshold=threshold,
        EvaluationPeriods=1, DatapointsToAlarm=1, TreatMissingData="missing",
        # A LAMBDA() source may answer several series, so an alarm watches one aggregate of them.
        Metrics=[{"Id": "raw", "Expression": f"LAMBDA('{connector}', 'load', {_LEVEL})",
                  "Period": _PERIOD, "ReturnData": False},
                 {"Id": "load", "Expression": "MAX(raw)", "Period": _PERIOD,
                  "ReturnData": True, "Label": "load"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))


def _settled_states(cw, names, budget_s=240):
    """Each alarm's state once none of them is still INSUFFICIENT_DATA."""
    deadline = time.monotonic() + budget_s
    while True:
        alarms = cw.describe_alarms(AlarmNames=names, AlarmTypes=["MetricAlarm"])["MetricAlarms"]
        states = {a["AlarmName"]: a["StateValue"] for a in alarms}
        if len(states) == len(names) and "INSUFFICIENT_DATA" not in states.values():
            return states
        if time.monotonic() > deadline:
            raise AssertionError(f"the alarms never left INSUFFICIENT_DATA: {states!r}")
        time.sleep(2)


def _handed_events(logs, name):
    """The events the connector logged it was invoked with."""
    found = []
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=f"/aws/lambda/{name}", filterPattern='"connector_event"')
    for page in pages:
        for ev in page["events"]:
            msg = ev["message"].strip()
            if msg.startswith("{"):
                found.append(json.loads(msg)["connector_event"])
    return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:metrics",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An alarm whose metric is a LAMBDA() data source is evaluated from GetMetricData events the
    connector answers: the one whose threshold is below the served level goes to ALARM, and its
    twin with a threshold above that level stays OK.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Create_MultiSource_Alarm.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")
    connector = ctx.unique_name("sim2real-xsvc-cwds-")
    _connector(ctx, iam, lam, logs, connector)

    breaching = ctx.unique_name("sim2real-xsvc-cwds-hi-")
    calm = ctx.unique_name("sim2real-xsvc-cwds-lo-")
    _alarm(ctx, cw, breaching, connector, _LEVEL - 30)
    _alarm(ctx, cw, calm, connector, _LEVEL + 30)

    states = _settled_states(cw, [breaching, calm])
    assert states[breaching] == "ALARM", (
        f"the alarm below the served level ended {states[breaching]!r}, expected ALARM")
    assert states[calm] == "OK", (
        f"the alarm above the served level ended {states[calm]!r}, expected OK")

    deadline = time.monotonic() + 90
    events = []
    while not events:
        try:
            events = [e for e in _handed_events(logs, connector)
                      if e.get("EventType") == "GetMetricData"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if not events:
            if time.monotonic() > deadline:
                raise AssertionError("the connector logged no GetMetricData event")
            time.sleep(2)
    shapes = {(e["GetMetricDataRequest"].get("Period"), tuple(e["GetMetricDataRequest"]["Arguments"]))
              for e in events}
    assert shapes == {(_PERIOD, ("load", _LEVEL))}, (
        f"the connector was handed requests {sorted(shapes)!r}, expected the alarm's period "
        f"{_PERIOD} and its arguments")
    windows = [e["GetMetricDataRequest"] for e in events]
    assert all(int(w["EndTime"]) > int(w["StartTime"]) for w in windows), (
        f"a request carried an empty window: {windows!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
