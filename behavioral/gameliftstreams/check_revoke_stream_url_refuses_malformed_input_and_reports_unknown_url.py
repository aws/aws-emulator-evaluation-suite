"""revoke-stream-url-refuses-malformed-input-and-reports-unknown-url."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-stream-url-refuses-malformed-input-and-reports-unknown-url"
GROUP = "validation"
SERVICES = ["gameliftstreams"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern, what):
    """Assert a server-minted identifier has its documented form before it is used."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern}"
    )


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises, the per-request Internal ID removed."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "")
        head, sep, tail = message.rpartition(" (Internal ID: ")
        if sep:
            assert tail.endswith(")"), f"malformed Internal ID suffix: {message!r}"
            message = head
        return err.get("Code"), message
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _active_group(ctx, gls):
    made = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-rv-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    group = made["Id"]
    ctx.on_cleanup(_teardown(lambda: gls.delete_stream_group(Identifier=group), _NOT_FOUND))
    _shaped(group, r"sg-[A-Za-z0-9]{9}", "the stream group id")
    _shaped(
        made["Arn"],
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:\d{{12}}:streamgroup/{group}",
        "the stream group ARN",
    )
    cap_s = 900.0
    timeout_s = _budget_s(ctx, cap_s, 120)
    end = time.monotonic() + timeout_s
    while True:
        status = gls.get_stream_group(Identifier=group)["Status"]
        if status in ("ACTIVE", "ACTIVE_WITH_ERRORS", "ERROR"):
            break
        if time.monotonic() >= end and timeout_s < cap_s:
            raise TimeoutError(
                f"stream group still {status!r}: the run budget ended first; not graded"
            )
        assert time.monotonic() < end, f"stream group still {status!r} at its deadline"
        time.sleep(2)
    assert status == "ACTIVE", f"stream group ended {status!r}"
    return made["Arn"], group


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RevokeStreamUrl refuses a malformed stream group or URL identifier and an unknown
    RevocationMode with ValidationException, while a well-formed request on an existing stream
    group passes validation and is refused only as ResourceNotFoundException for the unknown URL.
    """
    gls = ctx.client("gameliftstreams")
    group_arn, group = _active_group(ctx, gls)
    url_id = "su-6HJ3K9Lm2"
    app_arn = f"arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:application/a-4QR7S2Tu8"

    cases = [
        (
            dict(Identifier=app_arn, StreamUrlIdentifier=url_id, RevocationMode="REVOKE_URL"),
            ("ValidationException", "'Identifier' is not a valid resource ARN of type 'streamgroup'"),
        ),
        (
            dict(Identifier=group, StreamUrlIdentifier=group_arn, RevocationMode="REVOKE_URL"),
            ("ValidationException", "StreamUrlIdentifier is not a valid stream URL ARN"),
        ),
        (
            dict(Identifier=group, StreamUrlIdentifier=url_id, RevocationMode="REVOKE_ALL"),
            (
                "ValidationException",
                "1 validation error detected: Value 'REVOKE_ALL' at 'revocationMode' failed to "
                "satisfy constraint: Member must satisfy enum value set: "
                "[REVOKE_URL, REVOKE_AND_TERMINATE_SESSIONS]",
            ),
        ),
        (
            dict(Identifier=group, StreamUrlIdentifier=url_id, RevocationMode="REVOKE_URL"),
            (_NOT_FOUND, "Stream URL not found"),
        ),
    ]
    for request, expected in cases:
        got = _refused(lambda: gls.revoke_stream_url(**request))
        assert got == expected, f"RevokeStreamUrl {request!r} gave {got!r}, expected {expected!r}"

    after = gls.get_stream_group(Identifier=group)
    assert after["Status"] == "ACTIVE", f"the refusals left the stream group {after['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
