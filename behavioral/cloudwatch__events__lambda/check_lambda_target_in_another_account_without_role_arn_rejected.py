"""lambda-target-in-another-account-without-role-arn-rejected."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-in-another-account-without-role-arn-rejected"
GROUP = "eventing"
SERVICES = ["cloudwatch", "events", "lambda"]

_METRIC_WAIT_S = 420.0
# Documentation account id: the refused target names a function no one owns.
_OTHER_ACCOUNT = "111122223333"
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutTargets to be refused, but it returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return None\n")
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out only the new role's not-yet-assumable window."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _target_ids(ev, rule: str, bus: str) -> set:
    pages = ev.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return {t["Id"] for page in pages for t in page["Targets"]}


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A function target in another account is refused unless it names a RoleArn, and the refused
    request stores no target, while a same-account function needs no role and is invoked.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    cw = ctx.client("cloudwatch")

    role = ctx.unique_name("sim2real-xsvc-xacctrole-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-xacct-")
    fn_arn = _new_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bus = ctx.unique_name("sim2real-xsvc-xacctbus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-xacctrule-")
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": ["sim2real.xacct"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="own-rule", Action="lambda:InvokeFunction",
                       Principal="events.amazonaws.com", SourceArn=rule_arn)

    def _clear_targets() -> None:
        ids = sorted(_target_ids(ev, rule, bus))
        if ids:
            ev.remove_targets(Rule=rule, EventBusName=bus, Ids=ids)

    ctx.on_cleanup(_teardown(_clear_targets, "ResourceNotFoundException"))

    accepted = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "same-account", "Arn": fn_arn}])
    assert accepted["FailedEntryCount"] == 0, (
        f"a same-account function target without RoleArn was refused: {accepted['FailedEntries']!r}"
    )

    foreign_arn = f"arn:aws:lambda:{ctx.region}:{_OTHER_ACCOUNT}:function:{fn}"
    got = _refusal(lambda: ev.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "also-same-account", "Arn": fn_arn}, {"Id": "other-account", "Arn": foreign_arn}],
    ))
    want = ("ValidationException", f"RoleArn is required for target {foreign_arn}.")
    assert got == want, f"PutTargets naming another account's function answered {got!r}, expected {want!r}"

    ids = _target_ids(ev, rule, bus)
    assert ids == {"same-account"}, (
        f"after the refused batch the rule lists targets {sorted(ids)!r}; expected only 'same-account'"
    )

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    sent = ev.put_events(Entries=[{"EventBusName": bus, "Source": "sim2real.xacct",
                                   "DetailType": "cross-account probe", "Detail": "{}"}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"

    received = 0.0
    deadline = time.monotonic() + _METRIC_WAIT_S
    pause = 1.0
    # Lambda's per-function metrics arrive at one-minute resolution, a few minutes behind.
    while received < 1 and time.monotonic() <= deadline:
        points = cw.get_metric_statistics(
            Namespace="AWS/Lambda", MetricName="AsyncEventsReceived",
            Dimensions=[{"Name": "FunctionName", "Value": fn}], StartTime=start,
            EndTime=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2),
            Period=60, Statistics=["Sum"],
        )["Datapoints"]
        received = sum(p["Sum"] for p in points)
        if received < 1:
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    assert received >= 1, (
        f"the same-account target metered AsyncEventsReceived Sum={received!r}; expected at least 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
