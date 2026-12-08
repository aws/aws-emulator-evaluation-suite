"""list-key-rotations-unissued-marker-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-key-rotations-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["kms"]

_KEY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MATERIAL_ID = re.compile(r"^[a-f0-9]{64}$")
# Printable, within the documented Marker pattern and length, and never handed out by AWS.
_UNISSUED_MARKER = "bm90LWlzc3VlZC1ieS10aGlzLWtleQ"


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), status, err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for_rotation(kms, key_id: str, ctx) -> list:
    """Poll the default rotation listing until the on-demand rotation has completed."""
    budget = max(30.0, (ctx.time_left() or 240.0) - 60.0)
    deadline = time.monotonic() + budget
    while True:
        rotations = kms.list_key_rotations(KeyId=key_id)["Rotations"]
        if rotations:
            return rotations
        if time.monotonic() > deadline:
            raise AssertionError(f"no completed rotation was listed within {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListKeyRotations pages one key material at a time with the NextMarker it issued, and a
    Marker it never issued is refused with InvalidMarkerException, HTTP 400 and no message.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_ListKeyRotations.html
    """
    kms = ctx.client("kms")
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-behav-kms-rotations-"),
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert _KEY_ID.match(key_id), f"CreateKey returned a KeyId of unexpected shape {key_id!r}"
    first_material = key["CurrentKeyMaterialId"]
    assert _MATERIAL_ID.match(first_material), (
        f"CreateKey returned a CurrentKeyMaterialId of unexpected shape {first_material!r}"
    )

    kms.rotate_key_on_demand(KeyId=key_id)
    rotations = _wait_for_rotation(kms, key_id, ctx)
    assert len(rotations) == 1, f"one on-demand rotation listed {len(rotations)} entries: {rotations!r}"
    rotated_material = rotations[0]["KeyMaterialId"]

    page1 = kms.list_key_rotations(KeyId=key_id, IncludeKeyMaterial="ALL_KEY_MATERIAL", Limit=1)
    assert page1["Truncated"] is True, f"two key materials at Limit=1 gave Truncated={page1['Truncated']!r}"
    assert len(page1["Rotations"]) == 1, f"Limit=1 returned {len(page1['Rotations'])} entries"
    marker = page1.get("NextMarker", "")
    assert marker, f"a truncated page carried no NextMarker: {sorted(page1)!r}"

    page2 = kms.list_key_rotations(
        KeyId=key_id, IncludeKeyMaterial="ALL_KEY_MATERIAL", Limit=1, Marker=marker
    )
    assert page2["Truncated"] is False, f"the last page reported Truncated={page2['Truncated']!r}"
    assert "NextMarker" not in page2, f"the last page carried NextMarker {page2.get('NextMarker')!r}"
    paged = {r["KeyMaterialId"] for r in page1["Rotations"] + page2["Rotations"]}
    assert paged == {first_material, rotated_material}, (
        f"the two pages listed {len(paged)} distinct key materials, expected the original and the rotated one"
    )

    refusal = _refusal(
        lambda: kms.list_key_rotations(
            KeyId=key_id, IncludeKeyMaterial="ALL_KEY_MATERIAL", Limit=1, Marker=_UNISSUED_MARKER
        )
    )
    assert refusal == ("InvalidMarkerException", 400, ""), (
        f"a Marker the listing never issued gave {refusal!r}, expected InvalidMarkerException, 400, no message"
    )

    again = kms.list_key_rotations(
        KeyId=key_id, IncludeKeyMaterial="ALL_KEY_MATERIAL", Limit=1, Marker=marker
    )
    assert [r["KeyMaterialId"] for r in again["Rotations"]] == [
        r["KeyMaterialId"] for r in page2["Rotations"]
    ], "the issued marker no longer resumed at the same page after the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
