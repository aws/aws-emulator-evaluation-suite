"""list-faces-with-a-next-token-it-never-issued-rejected."""
from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-faces-with-a-next-token-it-never-issued-rejected"
GROUP = "pagination"
SERVICES = ["rekognition"]

# One person's face, shipped beside the check so a run fetches no media.
_PORTRAIT = Path(__file__).parent / "deployments" / "face.jpg"
# Well within the 255-character token limit, so only its origin makes it invalid.
_FORGED_TOKEN = "c2ltMnJlYWwtZm9yZ2VkLXBhZ2UtdG9rZW4"


def _drop_collection(rek, collection_id: str):
    def undo() -> None:
        try:
            rek.delete_collection(CollectionId=collection_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _index_face(rek, collection_id: str, image: bytes, label: str) -> dict:
    """IndexFaces, retried while a collection created moments ago is not yet visible to it."""
    for attempt in range(8):
        try:
            return rek.index_faces(
                CollectionId=collection_id, Image={"Bytes": image}, ExternalImageId=label, MaxFaces=1
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _first_page(rek, collection_id: str, want: int, budget_s: float = 60.0) -> dict:
    """A one-face first page, polled until the collection lists ``want`` faces in all."""
    deadline = time.monotonic() + budget_s
    while True:
        everything = rek.list_faces(CollectionId=collection_id, MaxResults=100)["Faces"]
        if len(everything) >= want:
            return rek.list_faces(CollectionId=collection_id, MaxResults=1)
        if time.monotonic() > deadline:
            raise AssertionError(f"collection listed {len(everything)} face(s), expected {want}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListFaces follows the NextToken it issued to the next face, but refuses a token it never issued
    with InvalidPaginationTokenException, and the refusal leaves the collection's faces as they were.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_ListFaces.html
    """
    rek = ctx.client("rekognition")
    collection_id = ctx.unique_name("sim2real-rek-facetoken-")
    rek.create_collection(CollectionId=collection_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_collection(rek, collection_id))

    portrait = _PORTRAIT.read_bytes()
    minted = set()
    for label in ("first-sitting", "second-sitting"):
        resp = _index_face(rek, collection_id, portrait, label)
        assert len(resp["FaceRecords"]) == 1, (
            f"IndexFaces for {label!r} stored {len(resp['FaceRecords'])} faces, expected 1"
        )
        minted.add(resp["FaceRecords"][0]["Face"]["FaceId"])

    first = _first_page(rek, collection_id, len(minted))
    issued = first.get("NextToken")
    assert len(first["Faces"]) == 1 and issued, (
        f"a one-face page of a two-face collection held {len(first['Faces'])} face(s), "
        f"token present: {bool(issued)}"
    )
    second = rek.list_faces(CollectionId=collection_id, MaxResults=1, NextToken=issued)
    walked = {f["FaceId"] for f in first["Faces"] + second["Faces"]}
    assert walked == minted, (
        f"the issued token led to {len(walked)} distinct face(s) over two pages, expected the "
        f"{len(minted)} indexed"
    )

    got = _refusal(
        lambda: rek.list_faces(CollectionId=collection_id, MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert got == ("InvalidPaginationTokenException", "Invalid pagination token"), (
        f"a NextToken ListFaces never issued answered {got!r}"
    )

    after = rek.list_faces(CollectionId=collection_id, MaxResults=100)
    assert {f["FaceId"] for f in after["Faces"]} == minted, (
        f"after the refusal the collection listed {len(after['Faces'])} face(s), expected "
        f"the {len(minted)} indexed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
