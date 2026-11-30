"""run-command-target-without-document-version-sends-the-default-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-target-without-document-version-sends-the-default-version"
GROUP = "run-command-target"
SERVICES = ["events", "ssm"]


def _command_doc(line: str) -> str:
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Echoes a label.",
        "parameters": {"label": {"type": "String", "default": "unset"}},
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "say",
            "inputs": {"runCommand": [line]},
        }],
    })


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


def _limit(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _commands(ssm, doc_arn: str) -> list[dict]:
    found = []
    for page in ssm.get_paginator("list_commands").paginate(
            Filters=[{"key": "DocumentName", "value": doc_arn}]):
        found.extend(page["Commands"])
    return found


def _label(command: dict) -> str:
    return command.get("Parameters", {}).get("label", ["<none>"])[0]


@tags("axis:happy-path", "cap:c1", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Run Command target whose Input names no document version sends the command for the
    document's default version ($DEFAULT), while the document's latest version is a newer one.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    doc = ctx.unique_name("sim2real-xsvc-rcdoc-")
    ssm.create_document(Name=doc, Content=_command_doc("echo first {{ label }}"),
                        DocumentType="Command", DocumentFormat="JSON", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    second = ssm.update_document(Name=doc, Content=_command_doc("echo second {{ label }}"),
                                 DocumentVersion="$LATEST", DocumentFormat="JSON")
    assert second["DocumentDescription"]["DocumentVersion"] == "2", (
        f"the update produced version {second['DocumentDescription']['DocumentVersion']!r}")

    doc_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}"
    role = ctx.unique_name("sim2real-xsvc-rcrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-command", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:SendCommand",
            "Resource": [doc_arn, f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-command"), "NoSuchEntity"))

    # The tag value is this run's own, so the command reaches no instance at all.
    selector = [{"Key": "tag:sim2real-run", "Values": [doc]}]
    source = f"custom.trigger.{doc}"
    rule = ctx.unique_name("sim2real-xsvc-rcrule-")
    events.put_rule(Name=rule, EventPattern=json.dumps({"source": [source]}), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, Targets=[
        {"Id": "labelled", "Arn": doc_arn, "RoleArn": role_arn,
         "RunCommandParameters": {"RunCommandTargets": selector},
         "Input": json.dumps({"label": ["labelled"]})},
        {"Id": "plain", "Arn": doc_arn, "RoleArn": role_arn,
         "RunCommandParameters": {"RunCommandTargets": selector}},
    ])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, Ids=["labelled", "plain"]),
        "ResourceNotFoundException"))

    # Target and role changes take a short while to apply, so the trigger is re-sent
    # until both targets have produced a command.
    by_label: dict[str, dict] = {}
    deadline = time.monotonic() + _limit(ctx, 240)
    sends = 0
    while set(by_label) != {"labelled", "<none>"}:
        if sends < 12:
            sent = events.put_events(Entries=[{"Source": source, "DetailType": "trigger",
                                               "Detail": "{}"}])
            assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
            sends += 1
        for _ in range(5):
            for command in _commands(ssm, doc_arn):
                by_label.setdefault(_label(command), command)
            if set(by_label) >= {"labelled", "<none>"}:
                break
            time.sleep(2)
        assert set(by_label) >= {"labelled", "<none>"} or time.monotonic() < deadline, (
            f"commands seen with labels {sorted(by_label)!r}, expected one from each target")

    assert set(by_label) == {"labelled", "<none>"}, f"commands carried labels {sorted(by_label)!r}"

    deadline = time.monotonic() + _limit(ctx, 60)
    while True:
        every = _commands(ssm, doc_arn)
        if all(c["Status"] not in ("Pending", "InProgress") for c in every):
            break
        assert time.monotonic() < deadline, (
            f"commands still in {sorted({c['Status'] for c in every})!r} at the deadline")
        time.sleep(2)

    for command in every:
        assert command["DocumentVersion"] == "$DEFAULT", (
            f"a command from the rule selects version {command['DocumentVersion']!r}, "
            "expected the default version selector '$DEFAULT'")
        assert command["Targets"] == selector, (
            f"command targets {command['Targets']!r}, expected the rule's tag selector")
        assert command["Status"] == "Success", (
            f"a command that matched no instance ended {command['Status']!r}")
        assert command.get("TargetCount") == 0, (
            f"a command for an unused tag counted {command.get('TargetCount')!r} targets")
    assert by_label["labelled"]["Parameters"] == {"label": ["labelled"]}, (
        f"the labelled target sent parameters {by_label['labelled']['Parameters']!r}")
    assert by_label["<none>"]["Parameters"] == {}, (
        f"the target without Input sent parameters {by_label['<none>']['Parameters']!r}")

    described = ssm.describe_document(Name=doc)["Document"]
    assert (described["DefaultVersion"], described["LatestVersion"]) == ("1", "2"), (
        f"default/latest are {described['DefaultVersion']!r}/{described['LatestVersion']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
