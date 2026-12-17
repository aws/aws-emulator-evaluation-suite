"""create-stack-naming-an-existing-alarm-rejected-by-default-validation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-naming-an-existing-alarm-rejected-by-default-validation"
GROUP = "pre-deployment-validation"
SERVICES = ["cloudformation", "cloudwatch"]

_TAG = {"Key": "sim2real", "Value": "cfn-alarm-existence-validation"}
_NAMESPACE = "Sim2Real/PreDeploy"


def _template(alarm_name: str) -> str:
    return json.dumps({
        "Resources": {
            "Watch": {
                "Type": "AWS::CloudWatch::Alarm",
                "Properties": {
                    "AlarmName": alarm_name,
                    "Namespace": _NAMESPACE,
                    "MetricName": "Requests",
                    "Statistic": "Sum",
                    "Period": 60,
                    "EvaluationPeriods": 1,
                    "Threshold": 99,
                    "ComparisonOperator": "GreaterThanThreshold",
                },
            }
        }
    })


def _wait_s(ctx, cap_s):
    """A poll deadline: cap_s, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _until(ctx, what, read, done, cap_s=300):
    """Read until done(value) holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {cap_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _status(cfn, ref):
    return cfn.describe_stacks(StackName=ref)["Stacks"][0]["StackStatus"]


def _terminal(status):
    return not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS"


def _drop_stack(cfn, name):
    """Delete the stack named ``name`` if it exists and wait for DELETE_COMPLETE."""
    try:
        stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 240
    while (status := _status(cfn, stack_id)) != "DELETE_COMPLETE":
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _validation_rows(cfn, **where):
    """(logical id, validation name, status, failure mode) of every VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        page = cfn.describe_events(**where, **({"NextToken": token} if token else {}))
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _threshold(cw, name):
    alarms = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert [a["AlarmName"] for a in alarms] == [name], f"alarm read returned {len(alarms)} alarm(s)"
    return alarms[0]["Threshold"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """CreateStack, validating by default, stops a template naming an alarm that already exists before
    provisioning and leaves that alarm as it was; a change set of the same template created with
    DisableValidation reaches CREATE_COMPLETE with no validation events.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cfn = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    taken = ctx.unique_name("sim2real-xsvc-alarm-")
    free = ctx.unique_name("sim2real-xsvc-alarm-")

    cw.put_metric_alarm(
        AlarmName=taken, Namespace=_NAMESPACE, MetricName="Requests", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=10, ComparisonOperator="GreaterThanThreshold", Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[taken]))
    assert _threshold(cw, taken) == 10.0, "the alarm created directly does not read back its threshold"

    control = ctx.unique_name("sim2real-xsvc-cfnval-ok-")
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[free]))
    ctx.on_cleanup(lambda: _drop_stack(cfn, control))
    control_id = cfn.create_stack(StackName=control, TemplateBody=_template(free), Tags=[_TAG])["StackId"]
    ok = _until(ctx, "control stack", lambda: _status(cfn, control_id), _terminal)
    assert ok == "CREATE_COMPLETE", f"the template naming a free alarm ended at {ok!r}"
    assert _threshold(cw, free) == 99.0, "the stack's alarm does not read back the template's threshold"

    blocked = ctx.unique_name("sim2real-xsvc-cfnval-no-")
    ctx.on_cleanup(lambda: _drop_stack(cfn, blocked))
    blocked_id = cfn.create_stack(StackName=blocked, TemplateBody=_template(taken), Tags=[_TAG])["StackId"]
    final = _until(ctx, "validated stack", lambda: _status(cfn, blocked_id), _terminal)
    assert final == "ROLLBACK_COMPLETE", f"the stack naming an existing alarm ended at {final!r}"
    rows = _validation_rows(cfn, StackName=blocked_id)
    assert rows == [("Watch", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL")], (
        f"validation events were {rows!r}"
    )
    resources = cfn.describe_stack_resources(StackName=blocked_id)["StackResources"]
    attempted = [(r["LogicalResourceId"], r["ResourceStatus"]) for r in resources]
    assert attempted == [], f"validation let the stack attempt {attempted!r}"
    assert _threshold(cw, taken) == 10.0, "the refused stack changed the existing alarm"

    deferred = ctx.unique_name("sim2real-xsvc-cfnval-off-")
    ctx.on_cleanup(lambda: _drop_stack(cfn, deferred))
    cs = cfn.create_change_set(
        StackName=deferred, ChangeSetName="unvalidated", ChangeSetType="CREATE",
        TemplateBody=_template(taken), Tags=[_TAG], DisableValidation=True,
    )
    made = _until(ctx, "unvalidated change set", lambda: cfn.describe_change_set(ChangeSetName=cs["Id"]),
                  lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert made["Status"] == "CREATE_COMPLETE", f"with DisableValidation the change set is {made['Status']!r}"
    skipped = _validation_rows(cfn, ChangeSetName=cs["Id"])
    assert skipped == [], f"DisableValidation still reported validation events {skipped!r}"
    assert _threshold(cw, taken) == 10.0, "creating the unexecuted change set changed the existing alarm"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
