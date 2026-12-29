"""alarm-gated-association-schedule-offset-past-six-days-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-gated-association-schedule-offset-past-six-days-rejected"
GROUP = "alarm-gated-association"
SERVICES = ["cloudwatch", "ssm"]

_CRON = "cron(0 3 ? * TUE#2 *)"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the association was accepted, AWS refuses it: {answer!r}")


def _ids_named(ssm, name: str) -> list:
    """Association ids whose AssociationName is ``name``, across every page."""
    found, token = [], None
    while True:
        kw = {"AssociationFilterList": [{"key": "AssociationName", "value": name}]}
        if token:
            kw["NextToken"] = token
        page = ssm.list_associations(**kw)
        found.extend(a["AssociationId"] for a in page.get("Associations", [])
                     if a.get("AssociationName") == name)
        token = page.get("NextToken")
        if not token:
            return found


def _drop_named(ssm, name: str) -> None:
    for assoc_id in _ids_named(ssm, name):
        _teardown(lambda i=assoc_id: ssm.delete_association(AssociationId=i),
                  "AssociationDoesNotExist")()


def _await_listing(ssm, name: str, want: list, budget_s: float) -> None:
    """Return once the associations listed under ``name`` are ``want``; raise if they never are."""
    stop = time.monotonic() + budget_s
    while True:
        seen = _ids_named(ssm, name)
        if seen == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{name!r} listed {seen!r}, expected {want!r}")
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An association gated on a CloudWatch alarm refuses a ScheduleOffset of 7 days and creates
    nothing; the same request at the 6-day maximum is stored with its offset and alarm.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateAssociation.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    doc = ctx.unique_name("sim2real-xsvc-offset-doc-")
    alarm = ctx.unique_name("sim2real-xsvc-offset-alarm-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    content = {
        "schemaVersion": "2.2",
        "description": "Writes one line.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                       "inputs": {"runCommand": ["echo offset"]}}],
    }
    ssm.create_document(Name=doc, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=ctx.unique_name("sim2real/xsvc-offset-"), MetricName="Quiet",
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="notBreaching",
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    # Matches no instance: the association is stored and scheduled but has nothing to run on.
    targets = [{"Key": "tag:sim2real-offset", "Values": [ctx.unique_name("none-")]}]
    gate = {"IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]}

    def create(name: str, offset: int):
        return ssm.create_association(
            Name=doc, AssociationName=name, Targets=targets, ScheduleExpression=_CRON,
            ApplyOnlyAtCronInterval=True, ScheduleOffset=offset, AlarmConfiguration=gate,
            Tags=tag,
        )

    refused_name = ctx.unique_name("sim2real-xsvc-offset-seven-")
    # Registered first: an association AWS wrongly accepts is still found by name and deleted.
    ctx.on_cleanup(lambda: _drop_named(ssm, refused_name))
    got = _refusal(lambda: create(refused_name, 7))
    want = ("ValidationException", "1 validation error detected: Value '7' at 'scheduleOffset' "
            "failed to satisfy constraint: Member must have value less than or equal to 6")
    assert got == want, f"ScheduleOffset 7 refused as {got!r}, expected {want!r}"

    accepted_name = ctx.unique_name("sim2real-xsvc-offset-six-")
    ctx.on_cleanup(lambda: _drop_named(ssm, accepted_name))
    made = create(accepted_name, 6)["AssociationDescription"]
    assoc_id = made["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=assoc_id),
                             "AssociationDoesNotExist"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", assoc_id), (
        f"AssociationId has {len(assoc_id)} chars, expected a UUID")

    stored = ssm.describe_association(AssociationId=assoc_id)["AssociationDescription"]
    assert stored.get("ScheduleOffset") == 6, f"ScheduleOffset read back {stored.get('ScheduleOffset')!r}"
    assert stored.get("ScheduleExpression") == _CRON, f"schedule read back {stored.get('ScheduleExpression')!r}"
    assert stored.get("ApplyOnlyAtCronInterval") is True, f"stored {stored.get('ApplyOnlyAtCronInterval')!r}"
    names = [a.get("Name") for a in stored.get("AlarmConfiguration", {}).get("Alarms", [])]
    assert names == [alarm], f"association gates on alarms {names!r}, expected only its own alarm"

    # The refused request left nothing behind; the accepted one lists under its name.
    _await_listing(ssm, accepted_name, [assoc_id], 60.0)
    leaked = _ids_named(ssm, refused_name)
    assert leaked == [], f"the refused ScheduleOffset 7 request created association(s) {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
