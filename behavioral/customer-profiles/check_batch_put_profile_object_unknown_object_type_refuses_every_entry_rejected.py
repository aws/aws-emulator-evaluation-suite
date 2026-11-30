"""batch-put-profile-object-unknown-object-type-refuses-every-entry-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-profile-object-unknown-object-type-refuses-every-entry-rejected"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_ABSENT = "ResourceNotFoundException"
_PROFILE_ID = re.compile(r"[a-f0-9]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _type_spec(otype: str) -> dict:
    """An object type keyed to its profile by ``carrier`` and to itself by ``waybill``."""
    return {
        "ObjectTypeName": otype,
        "Description": "freight waybills",
        "AllowProfileCreation": True,
        "Fields": {
            "carrier": {
                "ContentType": "STRING",
                "Source": "_source.carrier",
                "Target": "_profile.AccountNumber",
            },
            "waybill": {"ContentType": "STRING", "Source": "_source.waybill"},
        },
        "Keys": {
            "carrierRef": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["carrier"]}],
            "waybillRef": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["waybill"]}],
        },
    }


def _put_when_type_visible(cp, domain: str, otype: str, items: list) -> dict:
    """The batch answer once a newly created ``otype`` is visible to the batch path.

    A new object type propagates eventually: until then every entry is refused as type-not-found.
    """
    unseen = f"The ObjectTypeName {otype} is not found in the domain"
    for attempt in range(10):
        resp = cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=otype, Items=items)
        failed = resp.get("Failed", [])
        if resp.get("Successful") or not failed or any(f.get("Message") != unseen for f in failed):
            return resp
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"object type {otype!r} stayed invisible to BatchPutProfileObject: {resp!r}")


def _profiles_for(cp, domain: str, carrier: str) -> list:
    """Profiles the domain resolves for one ``carrierRef`` value."""
    found = cp.search_profiles(DomainName=domain, KeyName="carrierRef", Values=[carrier])
    return found.get("Items", [])


def _until_found(cp, domain: str, carrier: str, budget_s: float = 90.0):
    """``(seconds, profiles)`` once a search for ``carrier`` returns a profile."""
    start = time.monotonic()
    while True:
        hits = _profiles_for(cp, domain, carrier)
        if hits:
            return time.monotonic() - start, hits
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"no profile for carrier {carrier!r} within {budget_s}s")
        time.sleep(2)


def _absent_for(observe, latency_s: float, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch naming an object type the domain lacks is answered, not refused: every entry is
    listed in Failed with code 404 under its own Id, none persists, and the same batch is accepted
    once the type exists.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cpwb-")
    present = "FreightWaybill"
    pending = "ReturnWaybill"

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), _ABSENT))
    cp.put_profile_object_type(DomainName=domain, Tags={"sim2real": CHECK}, **_type_spec(present))
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=present), _ABSENT))

    control_carrier = ctx.unique_name("sim2real-cc-")
    control = _put_when_type_visible(
        cp, domain, present,
        [{"Id": "ctl-1", "Object": json.dumps({"carrier": control_carrier, "waybill": "wb-ctl"})}],
    )
    assert [i["Id"] for i in control.get("Successful", [])] == ["ctl-1"], (
        f"the control entry to an existing type was not accepted: {control!r}"
    )
    latency, _ = _until_found(cp, domain, control_carrier)

    carriers = {"ret-1": ctx.unique_name("sim2real-rc-"), "ret-2": ctx.unique_name("sim2real-rc-")}
    items = [
        {"Id": eid, "Object": json.dumps({"carrier": c, "waybill": f"wb-{eid}"})}
        for eid, c in carriers.items()
    ]
    refused = cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=pending, Items=items)
    assert refused["Successful"] == [], (
        f"entries for an absent object type were accepted: {refused['Successful']!r}"
    )
    failed = {f["Id"]: (f["Code"], f.get("Message")) for f in refused["Failed"]}
    expected = (404, f"The ObjectTypeName {pending} is not found in the domain")
    assert failed == {eid: expected for eid in carriers}, (
        f"Failed should hold every entry Id with {expected!r}, got {failed!r}"
    )
    assert len(refused["Failed"]) == len(items), (
        f"Failed lists {len(refused['Failed'])} entries for a batch of {len(items)}"
    )

    leaked = _absent_for(
        lambda: [p for c in carriers.values() for p in _profiles_for(cp, domain, c)], latency)
    assert leaked == [], f"refused entries still produced {len(leaked)} profile(s): {leaked!r}"

    cp.put_profile_object_type(DomainName=domain, Tags={"sim2real": CHECK}, **_type_spec(pending))
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=pending), _ABSENT))
    accepted = _put_when_type_visible(cp, domain, pending, items)
    assert accepted.get("Failed", []) == [], (
        f"the same batch was refused once the type existed: {accepted['Failed']!r}"
    )
    assert sorted(i["Id"] for i in accepted["Successful"]) == sorted(carriers), (
        f"Successful should list {sorted(carriers)}, got {accepted['Successful']!r}"
    )

    for eid, carrier in carriers.items():
        _, hits = _until_found(cp, domain, carrier)
        assert [p.get("AccountNumber") for p in hits] == [carrier], (
            f"entry {eid} should resolve one profile for its carrier, got {len(hits)} profile(s)"
        )
        pid = hits[0].get("ProfileId")
        assert isinstance(pid, str) and _PROFILE_ID.fullmatch(pid), (
            f"entry {eid} should resolve a profile with a 32-hex-digit ProfileId, got {pid!r}"
        )
        stored = cp.list_profile_objects(
            DomainName=domain, ObjectTypeName=pending, ProfileId=pid)["Items"]
        waybills = [json.loads(o["Object"]).get("waybill") for o in stored]
        assert waybills == [f"wb-{eid}"], (
            f"entry {eid} should store exactly its own waybill, got {waybills!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
