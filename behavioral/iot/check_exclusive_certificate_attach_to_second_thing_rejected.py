"""exclusive-certificate-attach-to-second-thing-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exclusive-certificate-attach-to-second-thing-rejected"
GROUP = "thing-principals"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_certificate(iot, cert_id: str) -> None:
    """Deactivate then delete a certificate, waiting out a detach that is still settling."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    for attempt in range(8):
        try:
            iot.delete_certificate(certificateId=cert_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeleteConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the attachment was expected to be refused but was accepted: {result!r}")


def _until(read, accept, what: str, budget_s: float = 60.0):
    """Repeat ``read()`` until ``accept`` holds on its result; raise naming the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {got!r}")
        time.sleep(2)


def _thing_principals(iot, thing: str) -> dict:
    pages = iot.get_paginator("list_thing_principals_v2").paginate(thingName=thing)
    return {o["principal"]: o["thingPrincipalType"] for page in pages
            for o in page["thingPrincipalObjects"]}


def _principal_things(iot, principal: str) -> dict:
    pages = iot.get_paginator("list_principal_things_v2").paginate(principal=principal)
    return {o["thingName"]: o["thingPrincipalType"] for page in pages
            for o in page["principalThingObjects"]}


def _new_certificate(ctx, iot) -> str:
    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_id = cert["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))
    arn = cert["certificateArn"]
    assert re.fullmatch(r"[0-9a-f]{64}", cert_id), (
        f"a certificate id should be 64 lowercase hex characters, got {len(cert_id)} characters"
    )
    assert arn == f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{cert_id}", (
        "the certificate ARN should be arn:aws:iot:<region>:<account>:cert/<certificate id>, "
        f"got one of {len(arn)} characters"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A certificate held by one thing through an exclusive attachment is refused for a second
    thing, while a non-exclusive certificate attaches to both; once detached it attaches anew.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/attach-thing-principal.html
    """
    iot = ctx.client("iot")
    first = ctx.unique_name("sim2real-excl-first-")
    second = ctx.unique_name("sim2real-excl-second-")
    for name in (first, second):
        iot.create_thing(thingName=name,
                         attributePayload={"attributes": {"sim2real": CHECK}})
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))

    held = _new_certificate(ctx, iot)
    open_cert = _new_certificate(ctx, iot)

    # Control: a non-exclusive certificate may serve several things.
    for name in (first, second):
        iot.attach_thing_principal(thingName=name, principal=open_cert,
                                   thingPrincipalType="NON_EXCLUSIVE_THING")
        ctx.on_cleanup(_teardown(
            lambda n=name: iot.detach_thing_principal(thingName=n, principal=open_cert),
            "ResourceNotFoundException"))
    shared_by = _until(lambda: _principal_things(iot, open_cert), lambda m: len(m) == 2,
                       "the non-exclusive certificate's two attachments")
    assert shared_by == {first: "NON_EXCLUSIVE_THING", second: "NON_EXCLUSIVE_THING"}, (
        f"the non-exclusive certificate should be attached to both things, got {shared_by!r}"
    )

    iot.attach_thing_principal(thingName=first, principal=held, thingPrincipalType="EXCLUSIVE_THING")
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=first, principal=held),
                             "ResourceNotFoundException"))
    _until(lambda: _principal_things(iot, held), bool, "the exclusive attachment")

    code, message = _refusal(lambda: iot.attach_thing_principal(
        thingName=second, principal=held, thingPrincipalType="NON_EXCLUSIVE_THING"))
    assert code == "InvalidRequestException", (
        f"attaching the held certificate to a second thing gave code {code!r}"
    )
    assert message.replace(held, "<principal>").replace(first, "<thing>") == (
        "Principal already has an exclusive Thing attached to it. "
        "Principal: <principal> Attached Exclusive Thing Name: <thing>"
    ), (
        f"the refusal should name the held certificate and its exclusive thing, got {message!r}"
    )

    on_second = _thing_principals(iot, second)
    assert held not in on_second and on_second.get(open_cert) == "NON_EXCLUSIVE_THING", (
        f"the second thing should hold only the non-exclusive certificate, got {on_second!r}"
    )
    holders = _principal_things(iot, held)
    assert holders == {first: "EXCLUSIVE_THING"}, (
        f"the refused attachment should leave the certificate on its first thing only, got {holders!r}"
    )

    iot.detach_thing_principal(thingName=first, principal=held)
    _until(lambda: _principal_things(iot, held), lambda m: m == {}, "the exclusive detach")

    # The registry may still see the old exclusive holder briefly after the detach lists empty.
    for attempt in range(8):
        try:
            iot.attach_thing_principal(thingName=second, principal=held,
                                       thingPrincipalType="EXCLUSIVE_THING")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=second, principal=held),
                             "ResourceNotFoundException"))
    moved = _until(lambda: _principal_things(iot, held), bool, "the attachment to the second thing")
    assert moved == {second: "EXCLUSIVE_THING"}, (
        f"after the detach the certificate should attach exclusively to the second thing, got {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
