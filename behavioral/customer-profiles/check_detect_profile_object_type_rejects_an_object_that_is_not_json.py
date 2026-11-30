"""detect-profile-object-type-rejects-an-object-that-is-not-json."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-profile-object-type-rejects-an-object-that-is-not-json"
GROUP = "object-type-detection"
SERVICES = ["customer-profiles"]

_RECORD = {"buyer_phone": "+12065550142", "order_ref": "ORD-77120"}
_NOT_JSON = "buyer_phone=+12065550142;order_ref=ORD-77120"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _paced(call, attempts: int = 8):
    """Run ``call``, backing off while the operation's low request rate throttles it."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            throttled = exc.response["Error"]["Code"].startswith("ThrottlingException")
            if not throttled or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop(call, *gone: str):
    """Run a delete; only the codes in ``gone`` mean there was nothing left to delete."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectProfileObjectType refuses an Objects entry that is not a serialized JSON object,
    while the same record serialized as JSON yields a mapping over its two fields.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-djs-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    got = _refusal(lambda: _paced(
        lambda: cp.detect_profile_object_type(DomainName=domain, Objects=[_NOT_JSON])
    ))
    assert got == ("BadRequestException", "Could not parse object string into Json."), (
        f"detection over a non-JSON entry answered {got!r}"
    )

    mappings = _paced(lambda: cp.detect_profile_object_type(
        DomainName=domain, Objects=[json.dumps(_RECORD)]
    ))["DetectedProfileObjectTypes"]
    assert len(mappings) == 1, f"detection over the JSON record returned {mappings!r}"
    sources = {f["Source"] for f in mappings[0]["Fields"].values()}
    assert sources == {f"_source.{k}" for k in _RECORD}, (
        f"the detected mapping reads the sources {sorted(sources)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
