"""list-associations-item-agrees-with-describe-association."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-associations-item-agrees-with-describe-association"
GROUP = "representation"
SERVICES = ["ssm"]

# Members ListAssociations shares with DescribeAssociation for the same association.
_SHARED = (
    "AssociationId", "AssociationName", "AssociationVersion", "DocumentVersion", "Duration",
    "InstanceId", "LastExecutionDate", "Name", "Overview", "ScheduleExpression",
    "ScheduleOffset", "TargetMaps", "Targets",
)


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


def _command_document(ssm, ctx) -> str:
    """Create a one-step Command document of the check's own and wait until it is Active."""
    name = ctx.unique_name("sim2real-doc-")
    content = {
        "schemaVersion": "2.2",
        "description": "Writes a marker line to standard output.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "marker",
                       "inputs": {"runCommand": ["echo state-manager-marker"]}}],
    }
    ssm.create_document(Name=name, Content=json.dumps(content), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    deadline = time.monotonic() + 60
    while (status := ssm.describe_document(Name=name)["Document"]["Status"]) != "Active":
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"the Command document settled in status {status!r}, not Active")
        time.sleep(1)
    return name


def _listed(ssm, assoc_name: str) -> list[dict]:
    """Every ListAssociations item filed under ``assoc_name``."""
    items = []
    pages = ssm.get_paginator("list_associations").paginate(
        AssociationFilterList=[{"key": "AssociationName", "value": assoc_name}]
    )
    for page in pages:
        items.extend(a for a in page["Associations"] if a.get("AssociationName") == assoc_name)
    return items


def _view(record: dict) -> dict:
    """The shared members of one association record, absent ones as None."""
    return {m: record.get(m) for m in _SHARED}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one association, the ListAssociations item and DescribeAssociation agree on every
    member they share, the schedule offset included, after an update moves it to version 2.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/state-manager-associations-creating.html
    """
    ssm = ctx.client("ssm")
    doc = _command_document(ssm, ctx)
    assoc_name = ctx.unique_name("sim2real-assoc-")
    # A tag key no instance carries: the association targets nothing and never runs.
    targets = [{"Key": f"tag:{ctx.unique_name('sim2real-none-')}", "Values": ["unmatched"]}]
    schedule = "cron(0 3 ? * THU#2 *)"

    def settings(offset: int) -> dict:
        return {
            "Name": doc, "DocumentVersion": "1", "AssociationName": assoc_name,
            "Targets": targets, "ScheduleExpression": schedule, "ScheduleOffset": offset,
            "ApplyOnlyAtCronInterval": True,
        }

    created = ssm.create_association(
        **settings(2), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["AssociationDescription"]
    assoc_id = created["AssociationId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_association(AssociationId=assoc_id), "AssociationDoesNotExist")
    )
    updated = ssm.update_association(AssociationId=assoc_id, **settings(4))
    assert updated["AssociationDescription"]["AssociationVersion"] == "2", (
        f"the update produced version {updated['AssociationDescription']['AssociationVersion']!r}"
    )

    deadline = time.monotonic() + 120
    while True:
        described = _view(ssm.describe_association(AssociationId=assoc_id)["AssociationDescription"])
        items = _listed(ssm, assoc_name)
        listed = _view(items[0]) if len(items) == 1 else None
        if listed == described and described["AssociationVersion"] == "2":
            break
        if time.monotonic() > deadline:
            diff = {m: (listed or {}).get(m) for m in _SHARED if (listed or {}).get(m) != described[m]}
            raise AssertionError(
                f"{len(items)} listed item(s) under the name; the list never agreed with "
                f"DescribeAssociation at version 2; listed values differing: {diff!r}, "
                f"described {described!r}"
            )
        time.sleep(2)

    expected = {
        "AssociationId": assoc_id, "AssociationName": assoc_name, "AssociationVersion": "2",
        "DocumentVersion": "1", "Name": doc, "ScheduleExpression": schedule,
        "ScheduleOffset": 4, "Targets": targets,
    }
    actual = {m: described[m] for m in expected}
    assert actual == expected, f"both views read {actual!r}, the update set {expected!r}"
    for member in ("InstanceId", "TargetMaps"):
        assert not described[member], (
            f"a tag-targeted association reads {member} {described[member]!r} in both views"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
