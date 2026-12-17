"""exclusive-thing-attachment-lists-as-exclusive-for-the-principal."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exclusive-thing-attachment-lists-as-exclusive-for-the-principal"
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


def _principal_things(iot, principal: str, **kw) -> dict:
    """``{thingName: thingPrincipalType}`` for every thing ListPrincipalThingsV2 names."""
    found = {}
    for page in iot.get_paginator("list_principal_things_v2").paginate(principal=principal, **kw):
        for obj in page["principalThingObjects"]:
            found[obj["thingName"]] = obj.get("thingPrincipalType")
    return found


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


def _attach(ctx, iot, thing: str, principal: str, kind: str) -> None:
    """Attach ``principal`` to ``thing`` as ``kind`` and detach it, waiting until it is gone."""
    iot.attach_thing_principal(thingName=thing, principal=principal, thingPrincipalType=kind)

    def detach() -> None:
        iot.detach_thing_principal(thingName=thing, principal=principal)
        _until(lambda: thing in _principal_things(iot, principal), False, "detach settled")

    ctx.on_cleanup(_teardown(detach, "ResourceNotFoundException"))


@tags(
    "axis:happy-path", "cap:c1", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """ListPrincipalThingsV2 reports EXCLUSIVE_THING for a principal attached exclusively, and its
    thingPrincipalType filter separates it from a principal attached non-exclusively.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListPrincipalThingsV2.html
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-exthing-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    exclusive = _new_certificate(ctx, iot)
    shared = _new_certificate(ctx, iot)
    _attach(ctx, iot, thing, exclusive, "EXCLUSIVE_THING")
    _attach(ctx, iot, thing, shared, "NON_EXCLUSIVE_THING")

    _until(
        lambda: _principal_things(iot, exclusive), {thing: "EXCLUSIVE_THING"},
        "ListPrincipalThingsV2 for the exclusively attached certificate",
    )
    _until(
        lambda: _principal_things(iot, shared), {thing: "NON_EXCLUSIVE_THING"},
        "ListPrincipalThingsV2 for the non-exclusively attached certificate",
    )

    only_exclusive = _principal_things(iot, exclusive, thingPrincipalType="EXCLUSIVE_THING")
    assert only_exclusive == {thing: "EXCLUSIVE_THING"}, (
        f"filtering the exclusive certificate by EXCLUSIVE_THING gave {only_exclusive!r}"
    )
    not_shared = _principal_things(iot, exclusive, thingPrincipalType="NON_EXCLUSIVE_THING")
    assert not_shared == {}, (
        f"filtering the exclusive certificate by NON_EXCLUSIVE_THING gave {not_shared!r}"
    )
    shared_as_exclusive = _principal_things(iot, shared, thingPrincipalType="EXCLUSIVE_THING")
    assert shared_as_exclusive == {}, (
        f"filtering the shared certificate by EXCLUSIVE_THING gave {shared_as_exclusive!r}"
    )

    by_thing = {}
    pages = iot.get_paginator("list_thing_principals_v2").paginate(thingName=thing)
    for page in pages:
        for obj in page["thingPrincipalObjects"]:
            by_thing[obj["principal"]] = obj.get("thingPrincipalType")
    assert by_thing == {exclusive: "EXCLUSIVE_THING", shared: "NON_EXCLUSIVE_THING"}, (
        f"ListThingPrincipalsV2 reported types {sorted(by_thing.values())!r} for "
        f"{len(by_thing)} principal(s), expected one EXCLUSIVE_THING and one NON_EXCLUSIVE_THING"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
