"""list-certificates-unissued-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-certificates-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

# Well-formed against the model's marker pattern, but never handed out by the service.
_UNISSUED = "bmV2ZXJJc3N1ZWRCeVRoaXNMaXN0aW5n"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {len(result.get('certificates', []))} item(s)")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListCertificates refuses a pattern-valid marker it never issued, while the marker it issued for a
    one-item page continues to a certificate the first page did not hold.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListCertificates.html
    """
    iot = ctx.client("iot")
    for _ in range(2):
        cert_id = iot.create_keys_and_certificate(setAsActive=False)["certificateId"]
        ctx.on_cleanup(
            _teardown(lambda c=cert_id: iot.delete_certificate(certificateId=c), "ResourceNotFoundException")
        )

    first = iot.list_certificates(pageSize=1)
    issued = first.get("nextMarker")
    assert issued, "a one-item page over at least two certificates carried no nextMarker"
    first_ids = {c["certificateId"] for c in first["certificates"]}
    following = iot.list_certificates(pageSize=1, marker=issued)
    next_ids = {c["certificateId"] for c in following["certificates"]}
    assert len(next_ids) == 1 and not (next_ids & first_ids), (
        f"the issued marker's page held {len(next_ids)} item(s), overlapping the first: {bool(next_ids & first_ids)}"
    )

    got = _refusal(lambda: iot.list_certificates(pageSize=1, marker=_UNISSUED))
    assert got == ("InvalidRequestException", "Invalid/Malformed marker passed for listCertificate"), (
        f"an unissued marker gave {got!r}"
    )

    again = iot.list_certificates(pageSize=1, marker=issued)
    again_ids = {c["certificateId"] for c in again["certificates"]}
    assert again_ids == next_ids, (
        f"after the refusal the issued marker's page held {len(again_ids)} item(s), same as before: {again_ids == next_ids}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
