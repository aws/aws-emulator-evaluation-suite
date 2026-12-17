"""exclusive-principal-attach-to-a-second-thing-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exclusive-principal-attach-to-a-second-thing-rejected"
GROUP = "thing-principals"
SERVICES = ["iot"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the attach to be refused, but it succeeded: {result!r}")


def _things_of(iot, principal: str) -> set:
    """Names of every thing ListPrincipalThingsV2 reports for ``principal``."""
    pages = iot.get_paginator("list_principal_things_v2").paginate(principal=principal)
    return {o["thingName"] for page in pages for o in page["principalThingObjects"]}


def _until(read, wanted, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``wanted``; raises naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == wanted:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: read {got!r} for {budget_s}s, expected {wanted!r}")
        time.sleep(2)


def _new_certificate(ctx, iot) -> str:
    """An inactive certificate that is deleted at the end; returns its ARN."""
    cert = iot.create_keys_and_certificate(setAsActive=False)
    cid = cert["certificateId"]
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_certificate(certificateId=cid), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"[0-9a-f]{64}", cid), f"certificateId is not 64 hex characters ({len(cid)})"
    arn = cert["certificateArn"]
    assert re.fullmatch(rf"arn:aws:iot:[a-z0-9-]+:\d{{12}}:cert/{cid}", arn), (
        "certificateArn does not have the arn:aws:iot:<region>:<account>:cert/<certificateId> shape"
    )
    return arn


def _detacher(iot, thing: str, principal: str):
    """Detach ``principal`` from ``thing`` and wait until the principal no longer lists it."""

    def detach() -> None:
        iot.detach_thing_principal(thingName=thing, principal=principal)
        _until(lambda: thing in _things_of(iot, principal), False, "detach settled")

    return _teardown(detach, "ResourceNotFoundException")


def _new_thing(ctx, iot, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    iot.create_thing(thingName=name)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=name), "ResourceNotFoundException"))
    return name


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A principal attached to one thing as EXCLUSIVE_THING cannot be attached to a second thing,
    while a non-exclusive principal can; once detached, the same attach succeeds.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_AttachThingPrincipal.html
    """
    iot = ctx.client("iot")
    first = _new_thing(ctx, iot, "sim2real-exfirst-")
    second = _new_thing(ctx, iot, "sim2real-exsecond-")
    exclusive = _new_certificate(ctx, iot)
    shared = _new_certificate(ctx, iot)

    # Positive control: a non-exclusive principal attaches to both things.
    for name in (first, second):
        iot.attach_thing_principal(
            thingName=name, principal=shared, thingPrincipalType="NON_EXCLUSIVE_THING"
        )
        ctx.on_cleanup(_detacher(iot, name, shared))
    _until(lambda: _things_of(iot, shared), {first, second}, "the shared certificate's things")

    iot.attach_thing_principal(
        thingName=first, principal=exclusive, thingPrincipalType="EXCLUSIVE_THING"
    )
    ctx.on_cleanup(_detacher(iot, first, exclusive))
    _until(lambda: _things_of(iot, exclusive), {first}, "the exclusive certificate's things")

    code, message = _refusal(
        lambda: iot.attach_thing_principal(
            thingName=second, principal=exclusive, thingPrincipalType="NON_EXCLUSIVE_THING"
        )
    )
    # The message names the principal and the exclusive thing; both are graded as placeholders.
    got = (code, message.replace(exclusive, "<principal>").replace(first, "<thing>"))
    expected = (
        "InvalidRequestException",
        "Principal already has an exclusive Thing attached to it. Principal: <principal> "
        "Attached Exclusive Thing Name: <thing>",
    )
    assert got == expected, (
        f"attaching the exclusive certificate to a second thing gave {got[0]!r} "
        f"{got[1].replace(ctx.account, '<account>')!r}, expected {expected[0]!r} {expected[1]!r}"
    )
    still = _things_of(iot, exclusive)
    assert still == {first}, f"after the refusal the exclusive certificate lists {sorted(still)!r}"
    on_second = {
        o["principal"]
        for page in iot.get_paginator("list_thing_principals_v2").paginate(thingName=second)
        for o in page["thingPrincipalObjects"]
    }
    assert exclusive not in on_second, "the refused attach still landed on the second thing"

    iot.detach_thing_principal(thingName=first, principal=exclusive)
    _until(lambda: _things_of(iot, exclusive), set(), "the exclusive certificate after detach")

    iot.attach_thing_principal(
        thingName=second, principal=exclusive, thingPrincipalType="NON_EXCLUSIVE_THING"
    )
    ctx.on_cleanup(_detacher(iot, second, exclusive))
    _until(lambda: _things_of(iot, exclusive), {second}, "the certificate re-attached after detach")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
