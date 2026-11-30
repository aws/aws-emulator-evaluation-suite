"""list-faces-pages-each-face-once-until-no-token."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-faces-pages-each-face-once-until-no-token"
GROUP = "pagination"
SERVICES = ["rekognition"]

# A frontal portrait photograph (CC0), 9380 bytes of JPEG.
_PORTRAIT_JPEG = (
    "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"
    "KLUkh1l//9k="
)

_COPIES = 3

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _index_once(rek, collection_id: str, image: bytes, label: str) -> list:
    """IndexFaces one face, retrying while a just-created collection is not yet visible."""
    for attempt in range(8):
        try:
            return rek.index_faces(
                CollectionId=collection_id, Image={"Bytes": image}, ExternalImageId=label,
                MaxFaces=1,
            )["FaceRecords"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0, 0.5 * 2 ** attempt))
    raise AssertionError("unreachable")


def _face_ids_when(rek, collection_id: str, want: set, budget_s: float = 30.0) -> set:
    """Poll an unpaged ListFaces until it lists exactly ``want``; raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = {f["FaceId"] for f in rek.list_faces(CollectionId=collection_id)["Faces"]}
        if listed == want:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"unpaged ListFaces listed {len(listed)} face(s) after {budget_s}s, "
                f"expected the {len(want)} indexed; missing {len(want - listed)}, "
                f"extra {len(listed - want)}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListFaces with MaxResults 1 hands back one face per page and a NextToken for the rest,
    until a page carries no token; together the pages hold every indexed face exactly once.
    """
    rek = ctx.client("rekognition")
    image = base64.b64decode(_PORTRAIT_JPEG)
    collection_id = ctx.unique_name("sim2real-rek-pages-")

    rek.create_collection(CollectionId=collection_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(
            lambda c=collection_id: rek.delete_collection(CollectionId=c),
            "ResourceNotFoundException",
        )
    )

    external_of = {}
    for n in range(_COPIES):
        label = f"portrait-copy-{n}"
        records = _index_once(rek, collection_id, image, label)
        assert len(records) == 1, f"IndexFaces {label!r} stored {len(records)} faces, expected 1"
        face_id = records[0]["Face"]["FaceId"]
        assert _UUID.fullmatch(face_id), (
            f"IndexFaces {label!r} minted a FaceId of {len(face_id)} characters, not a UUID"
        )
        external_of[face_id] = label
    assert len(external_of) == _COPIES, (
        f"{_COPIES} IndexFaces calls minted {len(external_of)} distinct FaceIds, expected {_COPIES}"
    )

    _face_ids_when(rek, collection_id, set(external_of))

    pages = []
    token = None
    for _ in range(_COPIES + 3):
        kwargs = {"NextToken": token} if token else {}
        resp = rek.list_faces(CollectionId=collection_id, MaxResults=1, **kwargs)
        pages.append([(f["FaceId"], f.get("ExternalImageId")) for f in resp["Faces"]])
        token = resp.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(
            f"ListFaces still returned a NextToken after {len(pages)} pages of MaxResults 1 "
            f"over {_COPIES} faces; page sizes {[len(p) for p in pages]!r}"
        )

    sizes = [len(p) for p in pages]
    assert all(s <= 1 for s in sizes), f"a MaxResults 1 page held more than one face: {sizes!r}"
    assert all(s == 1 for s in sizes[:-1]), (
        f"a page before the last came back empty though it carried a NextToken: {sizes!r}"
    )
    seen = [face_id for page in pages for face_id, _ in page]
    assert len(seen) == len(set(seen)), f"a face was listed on two pages; page sizes {sizes!r}"
    assert set(seen) == set(external_of), (
        f"the pages listed {len(set(seen))} of the {_COPIES} indexed faces; "
        f"{len(set(external_of) - set(seen))} lost, {len(set(seen) - set(external_of))} unknown"
    )
    labels = sorted(ext for page in pages for _, ext in page)
    assert labels == sorted(external_of.values()), (
        f"the paged faces carried ExternalImageIds {labels!r}, "
        f"expected {sorted(external_of.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
