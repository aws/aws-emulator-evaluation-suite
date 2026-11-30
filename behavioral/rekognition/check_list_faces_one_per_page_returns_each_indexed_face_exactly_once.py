"""list-faces-one-per-page-returns-each-indexed-face-exactly-once."""
from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-faces-one-per-page-returns-each-indexed-face-exactly-once"
GROUP = "pagination"
SERVICES = ["rekognition"]

# One person's face, shipped beside the check so a run fetches no media.
_PORTRAIT = Path(__file__).parent / "deployments" / "face.jpg"
_LABELS = ("portrait-a", "portrait-b", "portrait-c")


def _drop_collection(rek, collection_id: str):
    def undo() -> None:
        try:
            rek.delete_collection(CollectionId=collection_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _store_face(rek, collection_id: str, image: bytes, label: str) -> dict:
    """Index one face, waiting out a new collection's brief invisibility with a bounded backoff."""
    delay = 1.0
    for attempt in range(1, 9):
        try:
            return rek.index_faces(
                CollectionId=collection_id,
                Image={"Bytes": image},
                ExternalImageId=label,
                MaxFaces=1,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("IndexFaces retry loop ended without an answer")


def _walk_pages(rek, collection_id: str, page_size: int) -> list[list[dict]]:
    """Every ListFaces page, following NextToken until a page carries none."""
    pages: list[list[dict]] = []
    token = None
    for _ in range(20):
        kwargs = {"CollectionId": collection_id, "MaxResults": page_size}
        if token is not None:
            kwargs["NextToken"] = token
        resp = rek.list_faces(**kwargs)
        pages.append(resp["Faces"])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListFaces still issued a NextToken after {len(pages)} pages")


def _settled_pages(rek, collection_id: str, want: set[str], budget_s: float = 60.0) -> list[list[dict]]:
    """A full one-per-page walk, polled until every indexed face is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = _walk_pages(rek, collection_id, 1)
        ids = [f["FaceId"] for page in pages for f in page]
        if want <= set(ids) or time.monotonic() > deadline:
            return pages
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Faces just indexed are all listed when ListFaces is walked one face per page: each page holds
    exactly one face until all are listed, every token leads on, and no face is repeated or lost.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/list-faces-in-collection-procedure.html
    """
    rek = ctx.client("rekognition")
    collection_id = ctx.unique_name("sim2real-rek-facepages-")
    rek.create_collection(CollectionId=collection_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_collection(rek, collection_id))

    portrait = _PORTRAIT.read_bytes()
    indexed: dict[str, str] = {}
    for label in _LABELS:
        resp = _store_face(rek, collection_id, portrait, label)
        records = resp["FaceRecords"]
        assert len(records) == 1, f"IndexFaces for {label!r} stored {len(records)} faces, expected 1"
        indexed[records[0]["Face"]["FaceId"]] = label
    assert len(indexed) == len(_LABELS), (
        f"three IndexFaces calls minted {len(indexed)} distinct FaceIds, expected {len(_LABELS)}"
    )

    pages = _settled_pages(rek, collection_id, set(indexed))
    sizes = [len(p) for p in pages]
    # Each of the first len(indexed) pages holds one face; at most one empty page may end the walk.
    want = [1] * len(indexed)
    assert sizes in (want, want + [0]), (
        f"MaxResults=1 walk over {len(indexed)} faces gave page sizes {sizes!r}"
    )
    listed = [f["FaceId"] for page in pages for f in page]
    assert sorted(listed) == sorted(indexed), (
        f"one-per-page walk listed {len(listed)} face(s) ({len(set(listed))} distinct), expected "
        f"exactly the {len(indexed)} indexed, each once"
    )
    labels = {f["FaceId"]: f.get("ExternalImageId") for page in pages for f in page}
    assert labels == indexed, (
        f"listed ExternalImageIds {sorted(labels.values())!r}, expected {sorted(indexed.values())!r}"
    )

    whole = rek.list_faces(CollectionId=collection_id, MaxResults=10)
    assert "NextToken" not in whole, "a page larger than the collection still carried a NextToken"
    assert sorted(f["FaceId"] for f in whole["Faces"]) == sorted(indexed), (
        f"a single large page listed {len(whole['Faces'])} face(s), expected {len(indexed)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
