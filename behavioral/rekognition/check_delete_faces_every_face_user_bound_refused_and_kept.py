"""delete-faces-every-face-user-bound-refused-and-kept."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-faces-every-face-user-bound-refused-and-kept"
GROUP = "data-plane"
SERVICES = ["rekognition"]

_FACE_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _drop(undo):
    """Teardown that tolerates only ResourceNotFoundException."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return go


def _remove_member(rek, collection_id: str, user_id: str) -> None:
    """DeleteUser, skipped once ListUsers stops listing the user, since a repeat delete is refused."""
    listed = {u["UserId"] for u in rek.list_users(CollectionId=collection_id)["Users"]}
    if user_id in listed:
        rek.delete_user(CollectionId=collection_id, UserId=user_id)


def _settled(rek, collection_id: str, user_id: str) -> None:
    """Poll ListUsers until ``user_id`` reads ACTIVE, for at most 60 s."""
    stop = time.monotonic() + 60.0
    seen = None
    while True:
        for user in rek.list_users(CollectionId=collection_id)["Users"]:
            if user["UserId"] == user_id:
                seen = user.get("UserStatus")
        if seen == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{user_id!r} still {seen!r} after 60 s")
        time.sleep(2)


def _stored(rek, collection_id: str) -> dict:
    found = {}
    for page in rek.get_paginator("list_faces").paginate(CollectionId=collection_id):
        for face in page["Faces"]:
            found[face["FaceId"]] = face.get("UserId")
    return found


def _stored_once(rek, collection_id: str, want: dict) -> dict:
    """``_stored`` re-read every 2 s for up to 60 s until it matches ``want``; returns the last read."""
    stop = time.monotonic() + 60.0
    while True:
        now = _stored(rek, collection_id)
        if now == want or time.monotonic() > stop:
            return now
        time.sleep(2)


def _count_once(rek, collection_id: str, want: int) -> int:
    """DescribeCollection FaceCount, re-read for up to 60 s until it equals ``want``."""
    stop = time.monotonic() + 60.0
    while True:
        now = rek.describe_collection(CollectionId=collection_id)["FaceCount"]
        if now == want or time.monotonic() > stop:
            return now
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteFaces naming only user-bound faces still answers 200, deletes none of them and lists each
    in UnsuccessfulFaceDeletions; the faces stay stored until their user is deleted.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/delete-faces-procedure.html
    """
    rek = ctx.client("rekognition")
    jpeg = base64.b64decode("".join(_SITTER_B64.split()))
    collection_id = ctx.unique_name("sim2real-rek-allbound-")
    rek.create_collection(CollectionId=collection_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: rek.delete_collection(CollectionId=collection_id)))

    faces = []
    for tag in ("one", "two", "control"):
        got = rek.index_faces(CollectionId=collection_id, Image={"Bytes": jpeg}, ExternalImageId=tag, MaxFaces=1)
        assert len(got["FaceRecords"]) == 1, f"IndexFaces {tag!r} gave {got['FaceRecords']!r}"
        face_id = got["FaceRecords"][0]["Face"]["FaceId"]
        assert _FACE_ID.fullmatch(face_id), f"IndexFaces {tag!r} gave FaceId {face_id!r}, not a UUID"
        faces.append(face_id)
    assert len(set(faces)) == 3, f"three IndexFaces calls gave FaceIds {faces!r}, expected three distinct"
    one, two, control = faces

    member = ctx.unique_name("member-")
    rek.create_user(CollectionId=collection_id, UserId=member)
    ctx.on_cleanup(_drop(lambda: _remove_member(rek, collection_id, member)))
    joined = rek.associate_faces(CollectionId=collection_id, UserId=member, FaceIds=[one, two])
    assert sorted(f["FaceId"] for f in joined["AssociatedFaces"]) == sorted([one, two]), (
        f"AssociateFaces bound {joined['AssociatedFaces']!r}, expected both faces"
    )
    _settled(rek, collection_id, member)

    # positive control: an unbound face in the same collection deletes
    ok = rek.delete_faces(CollectionId=collection_id, FaceIds=[control])
    assert ok["DeletedFaces"] == [control], f"deleting the unbound control face gave {ok!r}"

    refused = rek.delete_faces(CollectionId=collection_id, FaceIds=[one, two])
    status = refused["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"an all-refused DeleteFaces answered HTTP {status!r}, expected 200"
    assert refused.get("DeletedFaces", []) == [], f"bound faces were reported deleted: {refused!r}"
    entries = sorted(
        (r["FaceId"], r.get("UserId"), tuple(r.get("Reasons", []))) for r in refused["UnsuccessfulFaceDeletions"]
    )
    want = sorted((f, member, ("ASSOCIATED_TO_AN_EXISTING_USER",)) for f in (one, two))
    assert entries == want, f"UnsuccessfulFaceDeletions was {entries!r}, expected {want!r}"

    kept = _stored_once(rek, collection_id, {one: member, two: member})
    assert kept == {one: member, two: member}, f"ListFaces after the refused delete: {kept!r}"
    count = _count_once(rek, collection_id, 2)
    assert count == 2, f"FaceCount after the refused delete was {count!r}, expected 2"

    # removing the user lifts the refusal: the identical call now deletes both faces
    rek.delete_user(CollectionId=collection_id, UserId=member)
    restored = rek.delete_faces(CollectionId=collection_id, FaceIds=[one, two])
    assert sorted(restored["DeletedFaces"]) == sorted([one, two]), f"after DeleteUser the delete gave {restored!r}"
    assert restored.get("UnsuccessfulFaceDeletions", []) == [], f"refusals after DeleteUser: {restored!r}"
    rest = _stored_once(rek, collection_id, {})
    assert rest == {}, f"faces left after the final delete: {rest!r}"


#: Base64 JPEG of one sitter's face, from a CC0 public-domain portrait painting.
_SITTER_B64 = """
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
fIqE4w8tPRAyGlmMKLUkh1l//9k=
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
