"""list-projects-summary-agrees-with-get-project."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-projects-summary-agrees-with-get-project'
GROUP = 'projects'
SERVICES = ['textract']

_FIELDS = ("ProjectArn", "ProjectName", "CreationTime")
_CONFIG = {
    "BoundingBox": {"State": "DISABLED"},
    "Granularity": {"Types": ["WORD", "LINE"]},
    "OutputFormat": {
        "TextFormat": {"Types": ["PLAIN_TEXT"]},
        "AdditionalFileFormat": {"State": "DISABLED"},
    },
}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summary(tx, arn: str):
    """The ListProjects row for ``arn`` across every page, or None while it is not listed."""
    token = None
    for _ in range(300):
        page = tx.list_projects(**({"NextToken": token} if token else {}))
        for row in page["Projects"]:
            if row["ProjectArn"] == arn:
                return row
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListProjects kept returning a NextToken for 300 pages")


def _agreeing(ctx, tx, arn: str, want_description: str):
    """Poll until GetProject shows ``want_description`` and the listed summary matches it."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        full = tx.get_project(ProjectArn=arn)
        row = _summary(tx, arn)
        if (row is not None and full.get("ProjectDescription") == want_description
                and all(row.get(f) == full.get(f) for f in _FIELDS)):
            return row, full
        if time.monotonic() > deadline:
            raise AssertionError(
                f"listing and GetProject did not agree in {cap:.0f}s: "
                f"listed {row!r}, read {[(f, full.get(f)) for f in _FIELDS]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A project's ListProjects summary carries the same ARN, name and creation time as
    GetProject, after creation and after UpdateProject, which keeps CreationTime fixed and advances
    LastModifiedTime.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/insights-working-with-projects.html
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-sumproj-")
    first_text = "summary relation before update"
    arn = tx.create_project(
        ProjectName=name, ProjectDescription=first_text,
        ExtractionConfiguration=_CONFIG, Tags={"sim2real": CHECK},
    )["ProjectArn"]
    ctx.on_cleanup(
        _teardown(lambda: tx.delete_project(ProjectArn=arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}:project/[a-zA-Z0-9-]{{12,36}}",
        arn,
    ), f"CreateProject returned ARN {arn!r}"

    row, full = _agreeing(ctx, tx, arn, first_text)
    assert (row["ProjectName"], full["ProjectName"]) == (name, name), (
        f"listing names {row.get('ProjectName')!r}, GetProject {full.get('ProjectName')!r}, sent {name!r}"
    )
    assert full["LastModifiedTime"] >= full["CreationTime"], (
        f"a new project was last modified {full['LastModifiedTime']!r}, "
        f"before its creation {full['CreationTime']!r}"
    )
    created = full["CreationTime"]
    modified = full["LastModifiedTime"]

    second_text = "summary relation after update"
    updated = tx.update_project(ProjectArn=arn, ProjectDescription=second_text)
    assert updated["ProjectArn"] == arn, f"UpdateProject answered ARN {updated.get('ProjectArn')!r}"

    row2, full2 = _agreeing(ctx, tx, arn, second_text)
    assert full2["CreationTime"] == created, (
        f"the update moved CreationTime from {created!r} to {full2['CreationTime']!r}"
    )
    assert full2["LastModifiedTime"] > modified, (
        f"the update left LastModifiedTime at {full2['LastModifiedTime']!r}, not after {modified!r}"
    )
    assert full2["LastModifiedTime"] >= created, (
        f"after the update LastModifiedTime {full2['LastModifiedTime']!r} precedes "
        f"CreationTime {created!r}"
    )
    assert full2["ExtractionConfiguration"] == _CONFIG, (
        f"a description update changed the extraction configuration to "
        f"{full2.get('ExtractionConfiguration')!r}"
    )
    assert row2["ProjectName"] == name, f"after the update the listing names {row2.get('ProjectName')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
