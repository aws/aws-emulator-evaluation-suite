"""list-projects-small-pages-match-default-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-projects-small-pages-match-default-listing'
GROUP = 'projects'
SERVICES = ['textract']

_PAGE = 2
_OWN_COUNT = 3
_CONFIG = {
    "BoundingBox": {"State": "DISABLED"},
    "Granularity": {"Types": ["LINE"]},
    "OutputFormat": {
        "TextFormat": {"Types": ["MARKDOWN"]},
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


def _walk(tx, page_size):
    """All pages of ListProjects at ``page_size`` (None: the service default), as lists of rows."""
    pages, token = [], None
    for _ in range(300):
        req = {} if page_size is None else {"MaxResults": page_size}
        if token:
            req["NextToken"] = token
        answer = tx.list_projects(**req)
        pages.append(answer["Projects"])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListProjects kept returning a NextToken for 300 pages")


def _until(ctx, read, ok, what: str):
    """Poll ``read()`` until ``ok(value)``, bounded by the run's remaining time."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProjects read two items per page yields each new project exactly once, in pages of at
    most two, and the same projects with the same summaries as the default-size listing.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_ListProjects.html
    """
    tx = ctx.client("textract")
    arn_shape = rf"arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}:project/[a-zA-Z0-9-]{{12,36}}"
    mine = {}
    for i in range(_OWN_COUNT):
        name = ctx.unique_name(f"sim2real-pgproj{i}-")
        arn = tx.create_project(
            ProjectName=name, ExtractionConfiguration=_CONFIG, Tags={"sim2real": CHECK}
        )["ProjectArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: tx.delete_project(ProjectArn=a), "ResourceNotFoundException")
        )
        assert re.fullmatch(arn_shape, arn), f"project {i} came back with ARN shape {arn!r}"
        mine[arn] = name
    assert len(mine) == _OWN_COUNT, f"{_OWN_COUNT} creates gave {len(mine)} distinct ARNs"

    def own_rows(pages):
        return [row for page in pages for row in page if row["ProjectArn"] in mine]

    default_pages = _until(
        ctx, lambda: _walk(tx, None),
        lambda pages: {r["ProjectArn"] for r in own_rows(pages)} == set(mine),
        "all new projects in the default listing",
    )
    small_pages = _until(
        ctx, lambda: _walk(tx, _PAGE),
        lambda pages: {r["ProjectArn"] for r in own_rows(pages)} == set(mine),
        "all new projects in the small-page listing",
    )

    sizes = [len(page) for page in small_pages]
    assert max(sizes) <= _PAGE, f"MaxResults={_PAGE} pages held {sizes!r} projects"
    assert len(small_pages) >= 2, (
        f"{_OWN_COUNT} projects at MaxResults={_PAGE} came back in {len(small_pages)} page(s)"
    )

    small = own_rows(small_pages)
    default = own_rows(default_pages)
    small_arns = [r["ProjectArn"] for r in small]
    default_arns = [r["ProjectArn"] for r in default]
    assert len(small_arns) == len(set(small_arns)) == _OWN_COUNT, (
        f"the small pages hold {len(small_arns)} rows for {len(set(small_arns))} own projects"
    )
    assert len(default_arns) == len(set(default_arns)) == _OWN_COUNT, (
        f"the default listing holds {len(default_arns)} rows for {len(set(default_arns))} own projects"
    )

    by_arn = {r["ProjectArn"]: r for r in default}
    for row in small:
        other = by_arn[row["ProjectArn"]]
        assert row["ProjectName"] == mine[row["ProjectArn"]], (
            f"a small page names a project {row.get('ProjectName')!r}, expected {mine[row['ProjectArn']]!r}"
        )
        assert (row["ProjectName"], row["CreationTime"]) == (other["ProjectName"], other["CreationTime"]), (
            f"the two listings disagree on a project: {row!r} versus {other!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
