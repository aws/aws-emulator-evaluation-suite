"""alarm-template-group-listing-tracks-its-template-count."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'alarm-template-group-listing-tracks-its-template-count'
GROUP = 'workflow-monitor'
SERVICES = ['medialive']

_USER_ID = re.compile(r"[0-9]{7}")


def _gone_ok(undo):
    """Cleanup that treats only NotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _listed_groups(ml) -> dict:
    """Every alarm template group the account lists, keyed by id."""
    found = {}
    for page in ml.get_paginator("list_cloud_watch_alarm_template_groups").paginate():
        for item in page["CloudWatchAlarmTemplateGroups"]:
            found[item["Id"]] = item
    return found


def _poll_listing(ml, want, budget_s: float, what: str):
    """Re-list until ``want(listing)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = _listed_groups(ml)
        if want(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s the group listing still did not show {what}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCloudWatchAlarmTemplateGroups lists a new group with its name, description and ARN, counts
    the templates created in it, and stops listing the group once it is deleted.
    """
    ml = ctx.client("medialive")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    name = ctx.unique_name("sim2real-cwgrp-")
    description = "groups alarm templates for one ingest path"

    group = ml.create_cloud_watch_alarm_template_group(
        Name=name, Description=description, Tags={"sim2real": CHECK}
    )
    group_id = group["Id"]
    ctx.on_cleanup(_gone_ok(lambda gid=group_id: ml.delete_cloud_watch_alarm_template_group(Identifier=gid)))
    assert _USER_ID.fullmatch(group_id), f"group id {group_id!r} is not seven digits"
    arn_shape = rf"arn:aws[a-z-]*:medialive:{ctx.region}:{ctx.account}:cloudwatch-alarm-template-group:{group_id}"
    assert re.fullmatch(arn_shape, group["Arn"]), f"group ARN has an unexpected shape: {group['Arn']!r}"

    listing = _poll_listing(ml, lambda groups: group_id in groups, budget, "the new group")
    summary = listing[group_id]
    assert summary["Name"] == name, f"listed name {summary['Name']!r}, expected the created name"
    assert summary.get("Description") == description, f"listed description {summary.get('Description')!r}"
    assert summary["Arn"] == group["Arn"], "listed ARN differs from the ARN the create returned"
    assert summary["TemplateCount"] == 0, f"a new group lists TemplateCount {summary['TemplateCount']!r}, expected 0"
    assert summary.get("Tags") == {"sim2real": CHECK}, f"listed tags {summary.get('Tags')!r}"
    by_name = [g for g in listing.values() if g["Name"] == name]
    assert len(by_name) == 1, f"{len(by_name)} listed groups carry the created name, expected 1"

    template_ids = []
    for metric, threshold in (("ActiveAlerts", 1.0), ("InputLossSeconds", 5.0)):
        template = ml.create_cloud_watch_alarm_template(
            GroupIdentifier=group_id,
            Name=ctx.unique_name("sim2real-cwtpl-"),
            MetricName=metric,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            Statistic="Maximum",
            Threshold=threshold,
            EvaluationPeriods=1,
            Period=60,
            TargetResourceType="MEDIALIVE_CHANNEL",
            TreatMissingData="notBreaching",
            Tags={"sim2real": CHECK},
        )
        tid = template["Id"]
        ctx.on_cleanup(_gone_ok(lambda t=tid: ml.delete_cloud_watch_alarm_template(Identifier=t)))
        assert _USER_ID.fullmatch(tid), f"template id {tid!r} is not seven digits"
        assert template["GroupId"] == group_id, "the template reports a group other than the one it was created in"
        template_ids.append(tid)

    listing = _poll_listing(
        ml, lambda groups: groups.get(group_id, {}).get("TemplateCount") == 2, budget, "TemplateCount 2"
    )
    assert listing[group_id]["Name"] == name, "the group's listed name changed after templates were added"

    ml.delete_cloud_watch_alarm_template(Identifier=template_ids[0])
    _poll_listing(
        ml, lambda groups: groups.get(group_id, {}).get("TemplateCount") == 1, budget, "TemplateCount 1"
    )

    ml.delete_cloud_watch_alarm_template(Identifier=template_ids[1])
    ml.delete_cloud_watch_alarm_template_group(Identifier=group_id)
    _poll_listing(ml, lambda groups: group_id not in groups, budget, "the deleted group gone")
    try:
        gone = ml.get_cloud_watch_alarm_template_group(Identifier=group_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message") or "")
    else:
        raise AssertionError(f"reading the deleted group succeeded: {gone.get('Name')!r}")
    # A missing group is answered with the code alone, carrying no message.
    assert got == ("NotFoundException", ""), f"reading the deleted group gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
