"""probe-with-expiry-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'probe-with-expiry-rejected'
GROUP = 'instrumentation-expiry'
SERVICES = ['application-signals']

_ENV = "canary"
_LOCATION = {"CodeLocation": {"Language": "Python", "CodeUnit": "search.indexer",
                              "ClassName": "Indexer", "MethodName": "flush",
                              "FilePath": "/opt/search/indexer.py"}}
_CAPTURE = {"CodeCapture": {"CaptureArguments": ["batch"], "CaptureLimits": {"MaxHits": 5}}}
_HASH = re.compile(r"[0-9a-f]{16}")


def _visible(fn):
    """``fn()`` once a just-created configuration is readable; bounded, retrying only not-found."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A probe is permanent, so a probe sent with an ExpiresAt is refused with
    ValidationException and stores nothing; the same probe without one is created with no expiry.
    """
    sig = ctx.client("application-signals")
    service = ctx.unique_name("sim2real-behav-appsig-prb-")
    key = {"InstrumentationType": "PROBE", "Service": service, "Environment": _ENV,
           "SignalType": "SNAPSHOT", "LocationIdentifier": _LOCATION}
    ctx.on_cleanup(_teardown(lambda: sig.delete_instrumentation_configuration(**key),
                             "ResourceNotFoundException"))
    request = {"InstrumentationType": "PROBE", "Service": service, "Environment": _ENV,
               "SignalType": "SNAPSHOT", "Location": _LOCATION, "CaptureConfiguration": _CAPTURE}

    expires_at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=1)
    code, message = _refusal(
        lambda: sig.create_instrumentation_configuration(**request, ExpiresAt=expires_at))
    assert (code, message) == ("ValidationException", "expiresAt is not supported for PROBE instrumentation type."), (
        f"a probe with ExpiresAt was refused with {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: sig.get_instrumentation_configuration(**key))
    assert (code, message) == (
        "ResourceNotFoundException", "The requested instrumentation configuration does not exist."
    ), (
        f"after the refused create, a read answered {code!r}: {message!r}"
    )

    made = sig.create_instrumentation_configuration(**request)
    assert made["InstrumentationType"] == "PROBE", (
        f"control probe was created as {made['InstrumentationType']!r}"
    )
    assert made.get("ExpiresAt") is None, (
        f"control probe was given ExpiresAt {made.get('ExpiresAt')!r}"
    )
    assert isinstance(made.get("LocationHash"), str) and _HASH.fullmatch(made["LocationHash"]), (
        f"control probe was created with LocationHash {made.get('LocationHash')!r}, "
        "expected 16 hex digits"
    )
    read = _visible(lambda: sig.get_instrumentation_configuration(**key))["Configuration"]
    assert read["LocationHash"] == made["LocationHash"], (
        "the probe read back under a different location hash than it was created with"
    )
    assert read.get("ExpiresAt") is None, (
        f"control probe read back with ExpiresAt {read.get('ExpiresAt')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
