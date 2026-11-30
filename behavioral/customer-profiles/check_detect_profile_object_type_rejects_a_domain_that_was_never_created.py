"""detect-profile-object-type-rejects-a-domain-that-was-never-created."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-profile-object-type-rejects-a-domain-that-was-never-created"
GROUP = "object-type-detection"
SERVICES = ["customer-profiles"]

_SAMPLE = json.dumps({"customer_email": "pat.lee@example.com", "loyalty_no": "LY-3381"})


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectProfileObjectType names a domain that does not exist and is refused as not found,
    without creating it; the same objects against an existing domain yield one mapping.
    """
    cp = ctx.client("customer-profiles")
    real = ctx.unique_name("sim2real-cp-det-")
    absent = ctx.unique_name("sim2real-cp-nodom-")
    cp.create_domain(DomainName=real, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: cp.delete_domain(DomainName=real), "ResourceNotFoundException"))

    detected = _paced(lambda: cp.detect_profile_object_type(DomainName=real, Objects=[_SAMPLE]))
    mappings = detected["DetectedProfileObjectTypes"]
    assert len(mappings) == 1, f"detection on the existing domain returned {mappings!r}"
    sources = {f["Source"] for f in mappings[0]["Fields"].values()}
    assert sources == {"_source.customer_email", "_source.loyalty_no"}, (
        f"the detected mapping reads the sources {sorted(sources)!r}"
    )

    got = _refusal(lambda: _paced(
        lambda: cp.detect_profile_object_type(DomainName=absent, Objects=[_SAMPLE])
    ))
    assert got == ("ResourceNotFoundException", f"Domain {absent} is not found"), (
        f"detection against the never-created domain answered {got!r}"
    )

    lookup = _refusal(lambda: cp.get_domain(DomainName=absent))
    assert lookup == ("ResourceNotFoundException", f"Domain {absent} is not found"), (
        f"after the refused detection GetDomain answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
