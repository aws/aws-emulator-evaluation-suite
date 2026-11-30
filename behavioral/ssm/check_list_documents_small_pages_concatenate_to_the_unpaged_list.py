"""list-documents-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-documents-small-pages-concatenate-to-the-unpaged-list"
GROUP = "documents"
SERVICES = ["ssm"]

_SESSION_DOC = (
    '{"schemaVersion": "1.0", "description": "Session preferences.",'
    ' "sessionType": "Standard_Stream", "inputs": {"idleSessionTimeout": "%d"}}'
)


def _guarded(undo):
    """Cleanup running ``undo``; only InvalidDocument (already deleted) is swallowed."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    return _go


def _walk(ssm, filters, page_size: int | None, max_pages: int = 25) -> list[list[str]]:
    """Every page of ListDocuments for ``filters``, as lists of names, following NextToken."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {"Filters": filters}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        resp = ssm.list_documents(**kwargs)
        pages.append([d["Name"] for d in resp["DocumentIdentifiers"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < max_pages, f"still paging after {max_pages} pages: {pages!r}"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ListDocuments paged one or two at a time yields pages within MaxResults whose concatenation
    is exactly the unpaged listing of the same filter, with no document returned twice.
    """
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("set-")
    filters = [
        {"Key": "Owner", "Values": ["Self"]},
        {"Key": "tag:sim2real-page-set", "Values": [marker]},
    ]
    names = set()
    for minutes in (11, 12, 13):
        name = ctx.unique_name("sim2real-pagedoc-")
        ssm.create_document(
            Name=name,
            Content=_SESSION_DOC % minutes,
            DocumentType="Session",
            DocumentFormat="JSON",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-page-set", "Value": marker}],
        )
        ctx.on_cleanup(_guarded(lambda n=name: ssm.delete_document(Name=n)))
        names.add(name)

    deadline = time.monotonic() + 90
    while True:
        unpaged = [n for page in _walk(ssm, filters, None) for n in page]
        if set(unpaged) == names:
            break
        assert time.monotonic() < deadline, (
            f"the unpaged listing never settled on the 3 created documents; last {unpaged!r}"
        )
        time.sleep(2)
    assert len(unpaged) == len(set(unpaged)), f"the unpaged listing repeats a name: {unpaged!r}"

    for size in (1, 2):
        pages = _walk(ssm, filters, size)
        oversized = [p for p in pages if len(p) > size]
        assert not oversized, f"MaxResults={size} returned pages {oversized!r}"
        flat = [n for p in pages for n in p]
        assert len(flat) == len(set(flat)), f"MaxResults={size} repeated a document: {pages!r}"
        assert sorted(flat) == sorted(unpaged), (
            f"MaxResults={size} pages {pages!r} do not concatenate to the unpaged {sorted(unpaged)!r}"
        )
        assert len(pages) >= -(-len(names) // size), (
            f"MaxResults={size} fit {len(names)} documents into {len(pages)} page(s)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
