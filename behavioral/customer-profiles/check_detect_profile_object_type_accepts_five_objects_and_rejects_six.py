"""detect-profile-object-type-accepts-five-objects-and-rejects-six."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-profile-object-type-accepts-five-objects-and-rejects-six"
GROUP = "object-type-detection"
SERVICES = ["customer-profiles"]


def _visits(count: int) -> list[str]:
    return [
        json.dumps({"visitor_email": f"guest{n}@example.com", "visit_no": f"V-{1000 + n}"})
        for n in range(count)
    ]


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
    """DetectProfileObjectType takes at most five sample objects: five yield one mapping, six are
    refused with a length validation error.

    Reference: https://docs.aws.amazon.com/customerprofiles/latest/APIReference/API_DetectProfileObjectType.html
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-d56-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    mappings = _paced(lambda: cp.detect_profile_object_type(
        DomainName=domain, Objects=_visits(5)
    ))["DetectedProfileObjectTypes"]
    assert len(mappings) == 1, f"five samples yielded {len(mappings)} mappings: {mappings!r}"
    sources = {f["Source"] for f in mappings[0]["Fields"].values()}
    assert sources == {"_source.visitor_email", "_source.visit_no"}, (
        f"the mapping over five samples reads {sorted(sources)!r}"
    )

    got = _refusal(lambda: _paced(
        lambda: cp.detect_profile_object_type(DomainName=domain, Objects=_visits(6))
    ))
    assert got == (
        "BadRequestException",
        "1 validation error detected: Value at 'objects' failed to satisfy constraint: "
        "Member must have length less than or equal to 5",
    ), f"six samples answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
