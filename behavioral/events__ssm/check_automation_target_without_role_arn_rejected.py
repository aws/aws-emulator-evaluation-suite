"""automation-target-without-role-arn-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-target-without-role-arn-rejected"
GROUP = "automation-target"
SERVICES = ["events", "ssm"]

_FINISHED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure",
             "CompletedWithSuccess", "Rejected", "Exited"}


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _targets(events, rule: str, bus: str) -> list[dict]:
    found: list[dict] = []
    kwargs = {"Rule": rule, "EventBusName": bus}
    while True:
        page = events.list_targets_by_rule(**kwargs)
        found.extend(page.get("Targets", []))
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _wait_s(ctx, cap: float, reserve: float = 60.0, floor: float = 30.0) -> float:
    """A wait bounded by the check's remaining budget, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - reserve))


def _runs(ssm, document: str) -> list[dict]:
    """Every Automation execution of ``document``, across pages."""
    found: list[dict] = []
    kwargs = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [document]}]}
    while True:
        page = ssm.describe_automation_executions(**kwargs)
        found.extend(
            e for e in page.get("AutomationExecutionMetadataList", [])
            if e.get("DocumentName") == document
        )
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _settled(ctx, ssm, document: str, cap: float) -> dict[str, dict]:
    """Each execution of ``document`` once all have reached a terminal status, by id."""
    done: dict[str, dict] = {}
    deadline = time.monotonic() + _wait_s(ctx, cap)
    while True:
        open_ids = []
        for meta in _runs(ssm, document):
            eid = meta["AutomationExecutionId"]
            if eid in done:
                continue
            ex = ssm.get_automation_execution(AutomationExecutionId=eid)["AutomationExecution"]
            if ex["AutomationExecutionStatus"] in _FINISHED:
                done[eid] = ex
            else:
                open_ids.append(eid)
        if not open_ids:
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(open_ids)} runbook execution(s) never finished")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Systems Manager Automation runbook target needs a role EventBridge starts it with:
    PutTargets without RoleArn is refused and stores nothing, so a matching event starts no
    runbook, while the same target with a role is kept and a matching event starts the runbook.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-event-bridge.html
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    document = ctx.unique_name("sim2real-xsvc-runbook-")
    ssm.create_document(
        Name=document, DocumentType="Automation", DocumentFormat="JSON", Tags=tag,
        Content=json.dumps({
            "schemaVersion": "0.3",
            "description": "Waits one second; records the Marker it was started with.",
            "parameters": {"Marker": {"type": "String"}},
            "mainSteps": [{"name": "pause", "action": "aws:sleep",
                           "inputs": {"Duration": "PT1S"}}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    definition = f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-definition/{document}"
    document_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{document}"

    role = ctx.unique_name("sim2real-xsvc-ebauto-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="start-runbook",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Action": "ssm:StartAutomationExecution",
                "Resource": [definition, f"{definition}:*", document_arn,
                             f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-execution/*"],
            }],
        }),
    )

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    source = f"sim2real.xsvc.{uuid.uuid4().hex[:12]}"
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    events.put_rule(Name=rule, EventBusName=bus, Tags=tag,
                    EventPattern=json.dumps({"source": [source]}))
    ctx.on_cleanup(_teardown(
        lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
    ))
    # Before the runbook document and role go, every execution the rule started must finish.
    ctx.on_cleanup(lambda: _settled(ctx, ssm, document, 180.0))
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["runbook"]),
        "ResourceNotFoundException",
    ))
    transformer = {"InputPathsMap": {"m": "$.detail.marker"}, "InputTemplate": '{"Marker": [<m>]}'}

    def send(marker: str) -> None:
        sent = events.put_events(Entries=[{
            "EventBusName": bus, "Source": source, "DetailType": "RunbookRequested",
            "Detail": json.dumps({"marker": marker}),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"

    code, message = _refusal(lambda: events.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "runbook", "Arn": definition, "InputTransformer": transformer}],
    ))
    assert code == "ValidationException", (
        f"PutTargets without RoleArn answered code {code!r}, expected 'ValidationException'"
    )
    # The message names the target's ARN, filled into the template's placeholder.
    template = "RoleArn is required for target <runbook>."
    assert message == template.replace("<runbook>", definition), (
        f"PutTargets without RoleArn answered {message.replace(definition, '<runbook>')!r}, "
        f"expected {template!r}"
    )
    stored = _targets(events, rule, bus)
    assert stored == [], f"the refused PutTargets still stored {len(stored)} target(s): {stored!r}"
    # Matched while the refused target was never stored, this event can start nothing.
    refused_marker = f"refused-{uuid.uuid4().hex}"
    send(refused_marker)

    accepted = events.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "runbook", "Arn": definition, "RoleArn": role_arn,
                  "InputTransformer": transformer}],
    )
    assert accepted["FailedEntryCount"] == 0, (
        f"the same target with a RoleArn was refused: {accepted['FailedEntries']!r}"
    )
    stored = _targets(events, rule, bus)
    assert [(t["Id"], t["Arn"], t.get("RoleArn")) for t in stored] == [
        ("runbook", definition, role_arn)
    ], f"the rule holds {[(t['Id'], t.get('RoleArn') == role_arn) for t in stored]!r}, expected the one target with its role"

    # The role is new, so an early delivery may be refused until it propagates; resend on a
    # bounded schedule until the runbook has been started.
    kept_markers: list[str] = []
    deadline = time.monotonic() + _wait_s(ctx, 420.0)
    next_send = 0.0
    while not _runs(ssm, document):
        now = time.monotonic()
        if len(kept_markers) < 6 and now >= next_send:
            kept_markers.append(f"kept-{uuid.uuid4().hex}")
            send(kept_markers[-1])
            next_send = now + 45.0
        if now > deadline:
            raise AssertionError(
                f"no runbook execution started after {len(kept_markers)} event(s) matched the "
                "rule holding the role-bearing target"
            )
        time.sleep(2)

    finished = _settled(ctx, ssm, document, 240.0)
    markers = sorted(m for ex in finished.values() for m in ex.get("Parameters", {}).get("Marker", []))
    assert refused_marker not in markers, (
        "the event matched while PutTargets without RoleArn had been refused started the runbook"
    )
    assert markers and set(markers) <= set(kept_markers), (
        f"the runbook's Marker parameters {markers!r} are not all from the {len(kept_markers)} "
        "event(s) sent after the role-bearing target was stored"
    )
    for ex in finished.values():
        status = ex["AutomationExecutionStatus"]
        assert status == "Success", f"the runbook the rule started ended {status!r}, not 'Success'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
