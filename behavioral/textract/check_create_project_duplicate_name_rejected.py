"""create-project-duplicate-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-project-duplicate-name-rejected'
GROUP = 'projects'
SERVICES = ['textract']

_ARN = re.compile(r"^arn:aws[a-z-]*:textract:[a-z0-9-]+:[0-9]{12}:project/[a-zA-Z0-9-]{12,36}$")


def _extraction(granularity: str) -> dict:
    return {
        "BoundingBox": {"State": "DISABLED"},
        "Granularity": {"Types": [granularity]},
        "OutputFormat": {
            "TextFormat": {"Types": ["MARKDOWN"]},
            "AdditionalFileFormat": {"State": "DISABLED"},
        },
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


def _named(tx, name: str) -> list:
    """The ARNs of every listed project called ``name``."""
    arns, token = [], None
    for _ in range(100):
        page = tx.list_projects(**({"NextToken": token} if token else {}))
        arns += [p["ProjectArn"] for p in page["Projects"] if p.get("ProjectName") == name]
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListProjects still returned a NextToken after 100 pages")


def _poll(ctx, read, done, what: str):
    """``read()`` until ``done(value)``, within the time the run has left."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second project under a name already in use is refused with ConflictException and leaves
    the first project unchanged, while the same request under a fresh name succeeds.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_CreateProject.html
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-proj-dup-")
    fresh = ctx.unique_name("sim2real-behav-proj-alt-")
    tags_ = {"sim2real": CHECK}

    first = tx.create_project(
        ProjectName=name, ProjectDescription="original", ExtractionConfiguration=_extraction("PAGE"),
        Tags=tags_,
    )["ProjectArn"]
    ctx.on_cleanup(
        _teardown(lambda: tx.delete_project(ProjectArn=first), "ResourceNotFoundException")
    )
    assert _ARN.match(first), f"CreateProject returned a ProjectArn of unexpected shape: {first!r}"

    try:
        dup = tx.create_project(
            ProjectName=name, ProjectDescription="replacement",
            ExtractionConfiguration=_extraction("LINE"), Tags=tags_,
        )
    except ClientError as exc:
        err = exc.response["Error"]
        refused = (err["Code"], err.get("Message", ""))
    else:
        arn = dup["ProjectArn"]
        ctx.on_cleanup(
            _teardown(lambda: tx.delete_project(ProjectArn=arn), "ResourceNotFoundException")
        )
        raise AssertionError(f"a second project named {name!r} was created: {dup!r}")
    expected = ("ConflictException", "A project with the same name already exists.")
    assert refused == expected, f"reusing the name gave {refused!r}, expected {expected!r}"

    stored = tx.get_project(ProjectArn=first)
    assert stored["ProjectDescription"] == "original", (
        f"the refused create changed the description to {stored.get('ProjectDescription')!r}"
    )
    assert stored["ExtractionConfiguration"]["Granularity"]["Types"] == ["PAGE"], (
        f"the refused create changed the granularity to "
        f"{stored['ExtractionConfiguration']['Granularity'].get('Types')!r}"
    )
    holders = _poll(ctx, lambda: _named(tx, name), lambda arns: first in arns,
                    "the first project listed under its name")
    assert holders == [first], f"the listing holds {len(holders)} projects named {name!r}"

    other = tx.create_project(
        ProjectName=fresh, ProjectDescription="replacement",
        ExtractionConfiguration=_extraction("LINE"), Tags=tags_,
    )["ProjectArn"]
    ctx.on_cleanup(
        _teardown(lambda: tx.delete_project(ProjectArn=other), "ResourceNotFoundException")
    )
    assert other != first and _ARN.match(other), (
        f"the fresh-name create returned {other!r} beside the first project's ARN"
    )
    got = tx.get_project(ProjectArn=other)
    assert (got["ProjectName"], got["ProjectDescription"]) == (fresh, "replacement"), (
        f"the fresh-name project reads back as {got.get('ProjectName')!r} "
        f"{got.get('ProjectDescription')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
