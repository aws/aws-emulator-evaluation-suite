"""search-image-sets-unknown-datastore-id-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-image-sets-unknown-datastore-id-rejected"
GROUP = "data-plane"
SERVICES = ["medical-imaging"]

_DATASTORE_ID = re.compile(r"[0-9a-z]{32}")


def _shaped(value, what: str) -> str:
    """``value`` if it has the datastore id shape; otherwise the check fails."""
    assert isinstance(value, str) and _DATASTORE_ID.fullmatch(value), (
        f"{what} has shape {type(value).__name__} of length {len(str(value))}, "
        f"not {_DATASTORE_ID.pattern}"
    )
    return value


def _paced(call):
    """Run ``call``; datastore create and delete are rate limited, so a throttle is retried a
    bounded number of times with backoff."""
    pause = 2.0
    for attempt in range(6):
        try:
            return call()
        except ClientError as exc:
            # AWS reports this throttle as one comma-joined code naming both throttle shapes.
            if "ThrottlingException" not in exc.response["Error"]["Code"] or attempt == 5:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _new_datastore(mi, name: str) -> str:
    return _paced(lambda: mi.create_datastore(
        datastoreName=name, clientToken=uuid.uuid4().hex, tags={"sim2real": CHECK}
    ))["datastoreId"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _status(mi, datastore_id: str) -> str:
    """The datastore's status, or GONE once AWS answers not found."""
    try:
        return mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _wait_status(mi, datastore_id: str, wanted: set[str], budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(mi, datastore_id)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"datastore stayed {status!r}, never one of {sorted(wanted)}")
        time.sleep(2)


def _delete_if_present(mi, datastore_id: str) -> None:
    try:
        _paced(lambda: mi.delete_datastore(datastoreId=datastore_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _search_by_patient(mi, datastore_id: str, patient: str) -> list:
    return mi.search_image_sets(
        datastoreId=datastore_id,
        searchCriteria={"filters": [{"operator": "EQUAL", "values": [{"DICOMPatientId": patient}]}]},
        maxResults=10,
    )["imageSetsMetadataSummaries"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchImageSets answers an ACTIVE datastore with an empty match list and refuses a
    well-formed datastore id that was never created as not found."""
    mi = ctx.client("medical-imaging")
    patient = "PID-" + uuid.uuid4().hex[:12].upper()

    datastore_id = _new_datastore(mi, ctx.unique_name("sim2real-ahi-srch-"))
    ctx.on_cleanup(lambda: _delete_if_present(mi, datastore_id))
    _shaped(datastore_id, "CreateDatastore datastoreId")
    _wait_status(mi, datastore_id, {"ACTIVE"}, 600)

    matches = _search_by_patient(mi, datastore_id, patient)
    assert matches == [], f"a datastore holding no image sets matched {len(matches)} for a new patient"

    # The reversed id keeps the datastore id shape, so only its absence can be refused.
    never = _shaped(datastore_id[::-1], "the never-created datastore id")
    assert never != datastore_id, "the reversed datastore id reads the same as the original"
    got = _refusal(lambda: _search_by_patient(mi, never, patient))
    assert got == ("ResourceNotFoundException", "Datastore resource is not found."), (
        f"searching a datastore id never created answered {got!r}"
    )

    still = _search_by_patient(mi, datastore_id, patient)
    assert still == [], f"the live datastore matched {len(still)} after the refused search"

    _paced(lambda: mi.delete_datastore(datastoreId=datastore_id))
    _wait_status(mi, datastore_id, {"GONE"}, 300)
    gone = _refusal(lambda: mi.get_datastore(datastoreId=datastore_id))
    assert gone == ("ResourceNotFoundException", "Datastore resource is not found."), (
        f"reading the deleted datastore answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
