"""list-data-set-revisions-single-item-pages-cover-every-revision-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-set-revisions-single-item-pages-cover-every-revision-once"
GROUP = "pagination"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")


def _id(value, what: str) -> str:
    """``value`` when it has the documented resource id form (30 to 40 alphanumerics)."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"{what} is not a 30-40 character alphanumeric id"
    return value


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


def _walk(dx, ds_id: str, page_size: int) -> list[list[str]]:
    """Every page of ListDataSetRevisions at ``page_size``, following NextToken to its end."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"DataSetId": ds_id, "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        resp = dx.list_data_set_revisions(**kwargs)
        pages.append([r["Id"] for r in resp["Revisions"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"NextToken never ran out after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDataSetRevisions at MaxResults=1 returns pages of at most one revision whose concatenation
    holds every revision of the data set exactly once, the same set one large page returns.
    """
    dx = ctx.client("dataexchange")
    ds_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT", Name=ctx.unique_name("dx-pages-"),
        Description="revision paging", Tags={"check": CHECK},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    _id(ds_id, "CreateDataSet Id")

    created = []
    for n in range(4):
        rev_id = dx.create_revision(DataSetId=ds_id, Comment=f"page member {n}", Tags={"check": CHECK})["Id"]
        ctx.on_cleanup(_teardown(
            lambda r=rev_id: dx.delete_revision(DataSetId=ds_id, RevisionId=r), "ResourceNotFoundException"
        ))
        created.append(_id(rev_id, f"CreateRevision Id {n}"))
    want = set(created)
    assert len(want) == 4, f"four creates returned only {len(want)} distinct revision ids"

    deadline = time.monotonic() + 60.0
    while True:
        whole = _walk(dx, ds_id, 200)
        if set(sum(whole, [])) == want:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"a 200-item listing held {len(sum(whole, []))} of the 4 revisions created")
        time.sleep(2.0)
    assert len(whole) == 1, f"four revisions at MaxResults=200 came back over {len(whole)} pages"

    pages = _walk(dx, ds_id, 1)
    sizes = [len(p) for p in pages]
    assert all(s <= 1 for s in sizes), f"MaxResults=1 returned pages of sizes {sizes!r}"
    joined = sum(pages, [])
    assert len(joined) == len(set(joined)), f"a revision repeated across pages: page sizes {sizes!r}"
    assert set(joined) == want, (
        f"single-item pages held {len(set(joined) & want)} of the 4 revisions and {len(set(joined) - want)} others"
    )
    assert len(joined) == 4, f"single-item pages carried {len(joined)} revisions, expected 4"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
