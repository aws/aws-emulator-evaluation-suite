"""create-association-schedule-offset-without-cron-interval-only-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-association-schedule-offset-without-cron-interval-only-rejected"
GROUP = "validation"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateAssociation to be refused, but it succeeded: {result!r}")


def _named(ssm, assoc_name: str) -> list[str]:
    """Ids of every association ListAssociations files under ``assoc_name``."""
    ids = []
    pages = ssm.get_paginator("list_associations").paginate(
        AssociationFilterList=[{"key": "AssociationName", "value": assoc_name}]
    )
    for page in pages:
        ids.extend(a["AssociationId"] for a in page["Associations"]
                   if a.get("AssociationName") == assoc_name)
    return ids


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAssociation refuses a ScheduleOffset unless ApplyOnlyAtCronInterval is set, and files no
    association; the identical request with ApplyOnlyAtCronInterval true is accepted with its offset.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/state-manager-associations-creating.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-doc-")
    content = {
        "schemaVersion": "2.2",
        "description": "Prints the host name.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "hostname",
                       "inputs": {"runCommand": ["hostname"]}}],
    }
    ssm.create_document(Name=doc, Content=json.dumps(content), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    deadline = time.monotonic() + 60
    while (status := ssm.describe_document(Name=doc)["Document"]["Status"]) != "Active":
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"the Command document settled in status {status!r}, not Active")
        time.sleep(1)

    # A tag key no instance carries: neither association targets anything or runs.
    targets = [{"Key": f"tag:{ctx.unique_name('sim2real-none-')}", "Values": ["unmatched"]}]

    def request(assoc_name: str) -> dict:
        return {"Name": doc, "AssociationName": assoc_name, "Targets": targets,
                "ScheduleExpression": "cron(30 23 ? * TUE#3 *)", "ScheduleOffset": 2,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}

    control_name = ctx.unique_name("sim2real-ok-")
    control = ssm.create_association(**request(control_name), ApplyOnlyAtCronInterval=True)
    control_id = control["AssociationDescription"]["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=control_id),
                             "AssociationDoesNotExist"))

    refused_name = ctx.unique_name("sim2real-bad-")

    def attempt():
        out = ssm.create_association(**request(refused_name))
        made = out["AssociationDescription"]["AssociationId"]
        ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=made),
                                 "AssociationDoesNotExist"))
        return out

    got = _refusal(attempt)
    expected = (
        "ValidationException",
        "ScheduleOffset is not supported for non ApplyOnlyAtCronInterval associations.",
    )
    assert got == expected, f"an offset without cron-interval-only got {got!r}, expected {expected!r}"

    # The control proves ListAssociations shows a new association before absence is read there.
    deadline = time.monotonic() + 90
    while control_id not in _named(ssm, control_name):
        if time.monotonic() > deadline:
            raise AssertionError("the accepted control association never reached ListAssociations")
        time.sleep(2)
    stray = _named(ssm, refused_name)
    assert stray == [], f"the refused request still filed {len(stray)} association(s)"

    described = ssm.describe_association(AssociationId=control_id)["AssociationDescription"]
    kept = (described.get("ScheduleOffset"), described.get("ApplyOnlyAtCronInterval"))
    assert kept == (2, True), f"the control reads (ScheduleOffset, ApplyOnlyAtCronInterval) {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
