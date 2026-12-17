"""validate-publisher-while-verification-pending-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-publisher-while-verification-pending-rejected"
GROUP = "publisher-verification"
SERVICES = ["agent-registry-control"]

_ARN = re.compile(r"^arn:aws[a-z-]*:agent-registry::\d{12}:publisher/domain/([a-z0-9.-]+)/[0-9a-f]{16}$")
_GONE_CAP_S = 120.0


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _wait_seconds(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 5.0))


def _publisher_gone(ctx, arc, arn: str) -> None:
    """Poll GetPublisher until the publisher is not found."""
    limit = _wait_seconds(ctx, _GONE_CAP_S)
    stop = time.monotonic() + limit
    while True:
        try:
            seen = arc.get_publisher(publisherArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"publisher still readable {limit:.0f}s after its delete: {seen['status']!r}")
        time.sleep(2)


def _drop_publisher(ctx, arc, arn: str):
    def undo() -> None:
        try:
            arc.delete_publisher(publisherArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _publisher_gone(ctx, arc, arn)

    return undo


def _listed_until(ctx, arc, arn: str) -> list:
    """Poll ListPublishers until the publisher appears; raise if it never does."""
    limit = _wait_seconds(ctx, _GONE_CAP_S)
    stop = time.monotonic() + limit
    while True:
        rows = _listed(arc, arn)
        if rows:
            return rows
        if time.monotonic() > stop:
            raise AssertionError(f"ListPublishers never showed the publisher within {limit:.0f}s")
        time.sleep(2)


def _listed(arc, arn: str) -> list:
    found = []
    token = None
    while True:
        page = arc.list_publishers(**({"nextToken": token} if token else {}))
        found.extend(p for p in page["items"] if p["publisherArn"] == arn)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidatePublisher refuses to restart verification while the publisher is still waiting in
    ACTION_REQUIRED, and the refusal leaves its status and DNS challenge exactly as issued; once the
    publisher is deleted the same call is denied instead.
    """
    arc = ctx.client("agent-registry-control")
    label = ctx.unique_name("sim2real-pub-").lower().replace("_", "-")
    domain = f"{label}.example.com"

    made = arc.create_publisher(value={"domain": domain}, tags={"sim2real": CHECK})
    arn = made["publisherArn"]
    ctx.on_cleanup(_drop_publisher(ctx, arc, arn))
    shape = _ARN.match(arn)
    assert shape, f"publisherArn {arn!r} is not a region-less domain publisher ARN"
    assert shape.group(1) == domain, f"publisherArn names {shape.group(1)!r}, not {domain!r}"
    assert made["status"] == "ACTION_REQUIRED", f"a new publisher started {made['status']!r}"
    issued = made["domainChallenge"]
    assert issued["recordName"] and issued["recordValue"], f"no usable challenge issued: {issued!r}"

    code, message = _refusal(lambda: arc.validate_publisher(publisherArn=arn))
    assert code == "ConflictException", f"restart while pending gave {code!r}: {message!r}"
    assert message == "Verification already in progress.", f"restart while pending refused with message {message!r}"

    after = arc.get_publisher(publisherArn=arn)
    assert after["status"] == "ACTION_REQUIRED", f"the refused restart left status {after['status']!r}"
    assert after["value"] == {"domain": domain}, f"the publisher now names {after['value']!r}"
    assert after["domainChallenge"] == issued, (
        f"the refused restart changed the challenge from {issued!r} to {after['domainChallenge']!r}"
    )

    rows = _listed_until(ctx, arc, arn)
    assert [r["status"] for r in rows] == ["ACTION_REQUIRED"], f"ListPublishers shows {rows!r}"
    assert rows[0]["value"] == {"domain": domain}, f"ListPublishers names {rows[0]['value']!r}"

    arc.delete_publisher(publisherArn=arn)
    _publisher_gone(ctx, arc, arn)

    gone = _refusal(lambda: arc.validate_publisher(publisherArn=arn))
    assert gone == ("AccessDeniedException", "Access denied."), (
        f"restart of the deleted publisher gave {gone!r}, not the refusal for a publisher the caller lacks"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
