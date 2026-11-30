"""delete-faces-refusals-name-each-face-and-its-user."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-faces-refusals-name-each-face-and-its-user"
GROUP = "data-plane"
SERVICES = ["rekognition"]

_BOUND = "ASSOCIATED_TO_AN_EXISTING_USER"
_FACE_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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


def _delete_user_if_listed(rek, collection_id: str, user_id: str) -> None:
    """Delete ``user_id`` unless ListUsers no longer shows it (DeleteUser on a gone user is refused)."""
    if any(u["UserId"] == user_id for u in rek.list_users(CollectionId=collection_id)["Users"]):
        rek.delete_user(CollectionId=collection_id, UserId=user_id)


def _wait_user_active(rek, collection_id: str, user_id: str, budget_s: float = 60.0) -> None:
    """Block until ``user_id`` is listed ACTIVE, so its face association has settled."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        users = rek.list_users(CollectionId=collection_id)["Users"]
        status = next((u.get("UserStatus") for u in users if u["UserId"] == user_id), None)
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"user {user_id!r} not ACTIVE after {budget_s}s: {status!r}")
        time.sleep(2)


def _faces_by_id(rek, collection_id: str) -> dict:
    """FaceId -> UserId (None when unbound) for every face ListFaces returns."""
    out = {}
    for page in rek.get_paginator("list_faces").paginate(CollectionId=collection_id):
        for face in page["Faces"]:
            out[face["FaceId"]] = face.get("UserId")
    return out


def _faces_settle_to(rek, collection_id: str, want: dict, budget_s: float = 60.0) -> dict:
    """ListFaces read until it equals ``want`` (a delete shows up there with a lag) or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _faces_by_id(rek, collection_id)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each face DeleteFaces refuses comes back in UnsuccessfulFaceDeletions under its own FaceId,
    naming the user that holds it and ASSOCIATED_TO_AN_EXISTING_USER, so a caller can tell entries apart.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_UnsuccessfulFaceDeletion.html
    """
    rek = ctx.client("rekognition")
    portrait = base64.b64decode("".join(_PORTRAIT_B64.split()))
    collection_id = ctx.unique_name("sim2real-rek-refusal-ids-")
    rek.create_collection(CollectionId=collection_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: rek.delete_collection(CollectionId=collection_id), "ResourceNotFoundException")
    )

    face_ids = []
    for n in range(3):
        rec = rek.index_faces(
            CollectionId=collection_id, Image={"Bytes": portrait}, ExternalImageId=f"take-{n}", MaxFaces=1
        )["FaceRecords"]
        assert len(rec) == 1, f"indexing take {n} gave {len(rec)} face records: {rec!r}"
        face_id = rec[0]["Face"]["FaceId"]
        assert _FACE_ID.fullmatch(face_id), f"IndexFaces take {n} gave FaceId {face_id!r}, not a UUID"
        face_ids.append(face_id)
    assert len(set(face_ids)) == 3, f"three indexings gave {len(set(face_ids))} distinct FaceIds"
    face_a, face_b, face_free = face_ids

    owner_a = ctx.unique_name("owner-a-")
    owner_b = ctx.unique_name("owner-b-")
    for user_id, face_id in ((owner_a, face_a), (owner_b, face_b)):
        rek.create_user(CollectionId=collection_id, UserId=user_id)
        ctx.on_cleanup(
            _teardown(
                lambda u=user_id: _delete_user_if_listed(rek, collection_id, u),
                "ResourceNotFoundException",
            )
        )
        bound = rek.associate_faces(CollectionId=collection_id, UserId=user_id, FaceIds=[face_id])
        assert [f["FaceId"] for f in bound["AssociatedFaces"]] == [face_id], (
            f"associating one face with {user_id!r} gave {bound['AssociatedFaces']!r}"
        )
        _wait_user_active(rek, collection_id, user_id)

    # positive control: the unbound face is deletable on its own
    freed = rek.delete_faces(CollectionId=collection_id, FaceIds=[face_free])
    assert freed["DeletedFaces"] == [face_free], f"deleting the unbound face gave {freed!r}"
    assert freed.get("UnsuccessfulFaceDeletions", []) == [], (
        f"deleting the unbound face reported refusals: {freed!r}"
    )

    answer = rek.delete_faces(CollectionId=collection_id, FaceIds=[face_b, face_a])
    refusals = answer["UnsuccessfulFaceDeletions"]
    assert len(refusals) == 2, f"expected one refusal per bound face, got {refusals!r}"
    by_face = {r["FaceId"]: (r.get("UserId"), r.get("Reasons")) for r in refusals}
    assert by_face == {face_a: (owner_a, [_BOUND]), face_b: (owner_b, [_BOUND])}, (
        f"refusals do not pair each face with its own user and reason: {by_face!r}"
    )
    assert answer.get("DeletedFaces", []) == [], f"bound faces were reported deleted: {answer!r}"

    stored = _faces_settle_to(rek, collection_id, {face_a: owner_a, face_b: owner_b})
    assert stored == {face_a: owner_a, face_b: owner_b}, (
        f"ListFaces after the refused delete shows {stored!r}, expected both bound faces kept"
    )

    # releasing one owner frees exactly its face: the other stays refused under its own id
    rek.delete_user(CollectionId=collection_id, UserId=owner_a)
    released = _faces_settle_to(rek, collection_id, {face_a: None, face_b: owner_b})
    assert released == {face_a: None, face_b: owner_b}, (
        f"ListFaces after deleting owner A shows {released!r}, expected face A unbound"
    )
    again = rek.delete_faces(CollectionId=collection_id, FaceIds=[face_b, face_a])
    assert again["DeletedFaces"] == [face_a], f"after releasing owner A, DeletedFaces was {again!r}"
    assert [(r["FaceId"], r.get("UserId"), r.get("Reasons")) for r in again["UnsuccessfulFaceDeletions"]] == [
        (face_b, owner_b, [_BOUND])
    ], f"after releasing owner A, refusals were {again['UnsuccessfulFaceDeletions']!r}"
    left = _faces_settle_to(rek, collection_id, {face_b: owner_b})
    assert left == {face_b: owner_b}, f"ListFaces after the second delete shows {left!r}, expected only face B"


#: One adult face, front-on: a detail of a museum portrait released into the public domain (CC0).
_PORTRAIT_B64 = """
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
fIqE4w8tPRAyGlmMKLUkh1l//9k=
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
