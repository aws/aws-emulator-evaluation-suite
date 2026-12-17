"""client-device-association-batch-over-one-hundred-entries-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "client-device-association-batch-over-one-hundred-entries-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2"]

_BATCH_MAX = 100


def _client_names(base: str, tag: str, count: int) -> list[str]:
    return [f"{base}-{tag}{i:03d}" for i in range(count)]


def _associated(gg, core: str) -> set[str]:
    """Every client device thing name associated with ``core``, across all pages."""
    pages = gg.get_paginator("list_client_devices_associated_with_core_device").paginate(
        coreDeviceThingName=core
    )
    return {d["thingName"] for page in pages for d in page["associatedClientDevices"]}


def _settle(read, want, timeout_s: float = 60.0):
    """Re-read until ``read()`` equals ``want``; raise with the last value otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"association set did not settle in {timeout_s:.0f}s: "
                f"{len(got)} listed, missing {sorted(want - got)[:5]!r}, "
                f"unexpected {sorted(got - want)[:5]!r}"
            )
        time.sleep(2)


def _too_many_message(names: list[str]) -> str:
    """The validation message AWS returns for an ``entries`` list over the maximum."""
    listed = ", ".join(f"AssociateClientDeviceWithCoreDeviceEntry(thingName={n})" for n in names)
    return (
        f"1 validation error detected: Value '[{listed}]' at 'entries' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_BATCH_MAX}"
    )


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {result!r}")


def _disassociate_all(gg, core: str, names: list[str]) -> None:
    """Disassociate ``names`` from ``core`` in batches the operation accepts; failures raise."""
    for start in range(0, len(names), _BATCH_MAX):
        chunk = names[start:start + _BATCH_MAX]
        resp = gg.batch_disassociate_client_device_from_core_device(
            coreDeviceThingName=core, entries=[{"thingName": n} for n in chunk]
        )
        failed = resp.get("errorEntries") or []
        assert failed == [], f"disassociation reported failures: {failed[:3]!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client-device association batch holds at most 100 entries: 100 associate, 101 are refused.

    The refused batch associates none of its devices, and the accepted 100 stay listed unchanged.
    """
    gg = ctx.client("greengrassv2")
    core = ctx.unique_name("sim2real-behav-ggv2-core-")
    accepted = _client_names(core, "a", _BATCH_MAX)
    refused = _client_names(core, "r", _BATCH_MAX + 1)
    # Disassociating a device that was never associated is accepted, so one teardown covers both.
    ctx.on_cleanup(lambda: _disassociate_all(gg, core, accepted + refused))

    resp = gg.batch_associate_client_device_with_core_device(
        coreDeviceThingName=core, entries=[{"thingName": n} for n in accepted]
    )
    assert (resp.get("errorEntries") or []) == [], (
        f"a 100-entry batch reported failed entries: {resp.get('errorEntries')!r}"
    )
    listed = _settle(lambda: _associated(gg, core), set(accepted))
    assert len(listed) == _BATCH_MAX, f"expected {_BATCH_MAX} associated, got {len(listed)}"

    got = _refusal(lambda: gg.batch_associate_client_device_with_core_device(
        coreDeviceThingName=core, entries=[{"thingName": n} for n in refused]
    ))
    want = ("ValidationException", _too_many_message(refused))
    assert got == want, f"a 101-entry batch answered {got[0]!r} with {got[1][-160:]!r}"

    # The refused batch changed nothing: three reads all list exactly the accepted 100.
    reads = [_associated(gg, core) for _ in range(3)]
    leaked = sorted(set().union(*reads) & set(refused))
    assert leaked == [], f"devices of the refused batch were associated: {leaked[:5]!r}"
    assert all(r == set(accepted) for r in reads), (
        f"the accepted association set changed after the refusal: sizes {[len(r) for r in reads]!r}"
    )

    _disassociate_all(gg, core, accepted)
    _settle(lambda: _associated(gg, core), set())


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
