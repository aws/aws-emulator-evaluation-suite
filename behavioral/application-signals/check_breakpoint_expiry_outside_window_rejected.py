"""breakpoint-expiry-outside-window-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'breakpoint-expiry-outside-window-rejected'
GROUP = 'instrumentation-expiry'
SERVICES = ['application-signals']

_ENV = "qa"
_TOO_SOON = timedelta(minutes=2)
_TOO_LATE = timedelta(hours=25)
_INSIDE = timedelta(hours=3)
_LOCATION = {"CodeLocation": {"Language": "Python", "CodeUnit": "billing.invoices",
                              "ClassName": "InvoiceRun", "MethodName": "finalize",
                              "FilePath": "/opt/billing/invoices.py"}}
_CAPTURE = {"CodeCapture": {"CaptureStackTrace": True, "CaptureLimits": {"MaxStackFrames": 4}}}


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
    """A breakpoint expiry must fall between 5 minutes and 24 hours ahead: one 2 minutes or
    25 hours ahead is refused with ValidationException and stores nothing, one 3 hours ahead is kept.
    """
    sig = ctx.client("application-signals")
    service = ctx.unique_name("sim2real-behav-appsig-win-")
    key = {"InstrumentationType": "BREAKPOINT", "Service": service, "Environment": _ENV,
           "SignalType": "SNAPSHOT", "LocationIdentifier": _LOCATION}
    ctx.on_cleanup(_teardown(lambda: sig.delete_instrumentation_configuration(**key),
                             "ResourceNotFoundException"))

    def create(expires_at):
        return sig.create_instrumentation_configuration(
            InstrumentationType="BREAKPOINT", Service=service, Environment=_ENV,
            SignalType="SNAPSHOT", Location=_LOCATION, CaptureConfiguration=_CAPTURE,
            ExpiresAt=expires_at,
        )

    now = datetime.now(timezone.utc).replace(microsecond=0)
    refusals = {
        _TOO_SOON: "expiresAt must be at least 5 minutes in the future for BREAKPOINT type.",
        _TOO_LATE: "expiresAt must be at most 24 hours in the future for BREAKPOINT type.",
    }
    for ahead, expected in refusals.items():
        code, message = _refusal(lambda ahead=ahead: create(now + ahead))
        assert (code, message) == ("ValidationException", expected), (
            f"expiry {ahead!r} ahead was refused with {code!r}: {message!r}"
        )

    code, message = _refusal(lambda: sig.get_instrumentation_configuration(**key))
    assert (code, message) == (
        "ResourceNotFoundException", "The requested instrumentation configuration does not exist."
    ), (
        f"after the refused creates, a read answered {code!r}: {message!r}"
    )

    wanted = now + _INSIDE
    made = create(wanted)
    assert made["ExpiresAt"] == wanted, (
        f"expiry {_INSIDE!r} ahead was stored as {made['ExpiresAt']!r}, sent {wanted!r}"
    )
    read = _visible(lambda: sig.get_instrumentation_configuration(**key))["Configuration"]
    assert read["ExpiresAt"] == wanted, (
        f"read back ExpiresAt {read['ExpiresAt']!r}, sent {wanted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
