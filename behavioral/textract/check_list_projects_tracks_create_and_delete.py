"""list-projects-tracks-create-and-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-projects-tracks-create-and-delete'
GROUP = 'projects'
SERVICES = ['textract']

_ARN = re.compile(r"^arn:aws[a-z-]*:textract:[a-z0-9-]+:[0-9]{12}:project/[a-zA-Z0-9-]{12,36}$")
_EXTRACTION = {
    "BoundingBox": {"State": "DISABLED"},
    "Granularity": {"Types": ["PAGE"]},
    "OutputFormat": {
        "TextFormat": {"Types": ["PLAIN_TEXT"]},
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


def _error_of(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(tx) -> tuple[list, int]:
    """Every row the listing returns, in order and with repeats kept, read one item per page,
    together with the number of pages read."""
    rows, token = [], None
    for pages in range(1, 201):
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = tx.list_projects(**kwargs)
        assert len(page["Projects"]) <= 1, (
            f"a MaxResults=1 page held {len(page['Projects'])} projects"
        )
        rows += page["Projects"]
        token = page.get("NextToken")
        if not token:
            return rows, pages
    raise AssertionError("ListProjects still returned a NextToken after 200 pages")


def _rows_for(rows: list, arn: str) -> list:
    """The listed rows whose ProjectArn is ``arn``."""
    return [row for row in rows if row["ProjectArn"] == arn]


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


def _create(ctx, tx, name: str) -> str:
    arn = tx.create_project(
        ProjectName=name,
        ExtractionConfiguration=_EXTRACTION,
        Tags={"sim2real": CHECK},
    )["ProjectArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: tx.delete_project(ProjectArn=a), "ResourceNotFoundException")
    )
    assert _ARN.match(arn), f"CreateProject returned a ProjectArn of unexpected shape: {arn!r}"
    return arn


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two new projects each appear once in the paginated project listing under their own names;
    deleting one removes only it from the listing and its reads, while the other stays readable.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/insights-working-with-projects.html
    """
    tx = ctx.client("textract")
    kept_name = ctx.unique_name("sim2real-behav-proj-kept-")
    gone_name = ctx.unique_name("sim2real-behav-proj-gone-")
    kept = _create(ctx, tx, kept_name)
    gone = _create(ctx, tx, gone_name)
    assert kept != gone, f"two creates with different names returned the same ARN {kept!r}"

    rows, pages = _poll(
        ctx, lambda: _listed(tx),
        lambda got: _rows_for(got[0], kept) and _rows_for(got[0], gone),
        "both new projects listed",
    )
    assert pages >= 2, f"two listed projects at MaxResults=1 came back in {pages} page(s)"
    for arn, name, role in ((kept, kept_name, "kept"), (gone, gone_name, "second")):
        mine = _rows_for(rows, arn)
        assert len(mine) == 1, f"the {role} project appears {len(mine)} times across the pages"
        assert mine[0]["ProjectName"] == name, (
            f"listing names the {role} project {mine[0].get('ProjectName')!r}, not {name!r}"
        )

    tx.delete_project(ProjectArn=gone)

    after, _ = _poll(ctx, lambda: _listed(tx), lambda got: not _rows_for(got[0], gone),
                     "the deleted project leaving the listing")
    remaining = len(_rows_for(after, kept))
    assert remaining == 1, (
        f"after deleting the other project, the kept one appears {remaining} times in the listing"
    )

    code, msg = _error_of(lambda: tx.get_project(ProjectArn=gone))
    assert (code, msg) == ("ResourceNotFoundException", "The requested project was not found."), (
        f"reading the deleted project gave {code!r} {msg!r}"
    )
    still = tx.get_project(ProjectArn=kept)
    assert (still["ProjectName"], still["Status"]) == (kept_name, "COMPLETED"), (
        f"the kept project reads back as {still.get('ProjectName')!r} {still.get('Status')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
