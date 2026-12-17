"""exclusive-thing-attachment-listed-with-its-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exclusive-thing-attachment-listed-with-its-type"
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


def _thing_principals(iot, thing: str, **kw) -> list:
    pages = iot.get_paginator("list_thing_principals_v2").paginate(thingName=thing, **kw)
    return [o for page in pages for o in page["thingPrincipalObjects"]]


def _principal_things(iot, principal: str) -> list:
    pages = iot.get_paginator("list_principal_things_v2").paginate(principal=principal)
    return [o for page in pages for o in page["principalThingObjects"]]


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A certificate attached with EXCLUSIVE_THING is listed with that type from both the thing
    and the certificate, apart from a NON_EXCLUSIVE_THING attachment, and the type filter splits them.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/attach-thing-principal.html
    """
    iot = ctx.client("iot")
    solo = ctx.unique_name("sim2real-excl-solo-")
    shared = ctx.unique_name("sim2real-excl-shared-")
    for name in (solo, shared):
        iot.create_thing(thingName=name,
                         attributePayload={"attributes": {"sim2real": CHECK}})
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))

    held = _new_certificate(ctx, iot)
    loose = _new_certificate(ctx, iot)

    iot.attach_thing_principal(thingName=solo, principal=held, thingPrincipalType="EXCLUSIVE_THING")
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=solo, principal=held),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=shared, principal=loose,
                               thingPrincipalType="NON_EXCLUSIVE_THING")
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=shared, principal=loose),
                             "ResourceNotFoundException"))

    on_solo = _until(lambda: _thing_principals(iot, solo), bool, "the exclusive attachment listing")
    assert on_solo == [{"principal": held, "thingPrincipalType": "EXCLUSIVE_THING"}], (
        f"the exclusively attached thing should list its one certificate as EXCLUSIVE_THING, got {on_solo!r}"
    )
    on_shared = _until(lambda: _thing_principals(iot, shared), bool, "the shared attachment listing")
    assert on_shared == [{"principal": loose, "thingPrincipalType": "NON_EXCLUSIVE_THING"}], (
        f"the non-exclusively attached thing should list NON_EXCLUSIVE_THING, got {on_shared!r}"
    )

    only_exclusive = _thing_principals(iot, solo, thingPrincipalType="EXCLUSIVE_THING")
    assert [o["principal"] for o in only_exclusive] == [held], (
        f"filtering on EXCLUSIVE_THING should keep the exclusive certificate, got {only_exclusive!r}"
    )
    only_shared = _thing_principals(iot, solo, thingPrincipalType="NON_EXCLUSIVE_THING")
    assert only_shared == [], (
        f"filtering on NON_EXCLUSIVE_THING should drop the exclusive certificate, got {only_shared!r}"
    )

    from_cert = _until(lambda: _principal_things(iot, held), bool, "the certificate's thing listing")
    assert from_cert == [{"thingName": solo, "thingPrincipalType": "EXCLUSIVE_THING"}], (
        f"the certificate should name its one thing as EXCLUSIVE_THING, got {from_cert!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
