"""each-filter-field-selects-records-carrying-its-value."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'each-filter-field-selects-records-carrying-its-value'
GROUP = 'filters'
SERVICES = ['agent-discovery']

# Among the commercial Regions this runs in, only us-east-1 serves this API.
_REGION = "us-east-1"
_PAGE_CAP = 50
_FIELDS = ("identifier", "domain", "recordType", "descriptorType", "provenance", "recordVersion")


def _read(ctx, ad, filters=None) -> dict[str, dict]:
    """Every record one search returns, keyed by its serialized identifier."""
    req: dict = {"maxResults": 100}
    if filters is not None:
        req["filters"] = filters
    out: dict[str, dict] = {}
    for _ in range(_PAGE_CAP):
        page = ad.search_public_records(**req)
        out.update({json.dumps(r["identifier"], sort_keys=True): r for r in page["records"]})
        if "nextToken" not in page:
            return out
        assert (ctx.time_left() or 900.0) > 20, f"time ran out paging a search on {filters!r}"
        token = page["nextToken"]
        assert isinstance(token, str) and token, f"a search on {filters!r} returned nextToken {token!r}"
        req["nextToken"] = token
    raise AssertionError(f"a search on {filters!r} did not end within {_PAGE_CAP} pages")


def _slot_type(slot: str) -> str:
    """A descriptor slot name as the descriptorType filter spells it (mcpServer -> MCP_SERVER)."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", slot).upper()


def _relations(rec: dict) -> set[str]:
    return {p["relation"] for t in rec.get("trustManifests", []) for p in t.get("provenance", [])}


def _carriers(records: dict[str, dict], holds) -> set[str]:
    return {k for k, r in records.items() if holds(r)}


def _refusal(ad, filters) -> tuple[str, str]:
    """The (code, message) a search on ``filters`` is refused with; an accepted one raises."""
    try:
        page = ad.search_public_records(filters=filters, maxResults=10)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a search on {filters!r} was accepted with {len(page['records'])} record(s)")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each documented filter field, and $prefix on identifier, returns exactly the records that carry
    the value, while a field outside the six and $prefix on domain are refused with ValidationException.
    """
    ad = ctx.client("agent-discovery", region=_REGION)
    before = _read(ctx, ad)
    assert before, "the unfiltered search returned no records"
    sample = next((r for r in before.values() if r.get("domain")), None)
    assert sample, "no record of the unfiltered search carries a domain"
    uri = next((r["identifier"]["uri"] for r in before.values() if r["identifier"].get("uri")), None)
    assert uri, "no record of the unfiltered search carries a uri identifier"
    slot = next((s for r in before.values() for s in (r.get("descriptors") or {})), None)
    assert slot, "no record of the unfiltered search carries a descriptor"
    relation = next((x for r in before.values() for x in sorted(_relations(r))), None)
    assert relation, "no record of the unfiltered search carries a provenance link"
    version = next((r["recordVersion"] for r in before.values() if r.get("recordVersion")), None)
    assert version, "no record of the unfiltered search carries a recordVersion"
    head = uri[: max(1, len(uri) // 2)]

    probes = [
        ("identifier $eq", {"identifier": {"$eq": uri}}, lambda r: r["identifier"].get("uri") == uri),
        ("identifier $prefix", {"identifier": {"$prefix": head}},
         lambda r: r["identifier"].get("uri", "").startswith(head)),
        ("domain $eq", {"domain": {"$eq": sample["domain"]}}, lambda r: r.get("domain") == sample["domain"]),
        ("recordType $eq", {"recordType": {"$eq": sample["recordType"]}},
         lambda r: r["recordType"] == sample["recordType"]),
        ("descriptorType $eq", {"descriptorType": {"$eq": _slot_type(slot)}},
         lambda r: slot in (r.get("descriptors") or {})),
        ("provenance $eq", {"provenance": {"$eq": relation}}, lambda r: relation in _relations(r)),
        ("recordVersion $eq", {"recordVersion": {"$eq": version}}, lambda r: r.get("recordVersion") == version),
    ]
    results = {label: _read(ctx, ad, filters) for label, filters, _ in probes}
    after = _read(ctx, ad)

    for label, _, holds in probes:
        got = results[label]
        assert got, f"{label} on a value a record carries returned no records"
        wrong = len(got) - len(_carriers(got, holds))
        assert not wrong, f"{label} returned {wrong} of {len(got)} record(s) that do not carry the value"
        stable = _carriers(before, holds) & _carriers(after, holds)
        missing = stable - set(got)
        assert not missing, f"{label} omitted {len(missing)} record(s) that carry the value in both unfiltered reads"
        unseen = set(got) - set(before) - set(after)
        assert not unseen, f"{label} returned {len(unseen)} record(s) neither unfiltered read returned"

    narrow = results["identifier $eq"]
    keyed = next((k for k, r in before.items() if r["identifier"].get("uri") == uri), None)
    assert keyed in narrow, "identifier $eq a record's uri did not return that record"

    got = _refusal(ad, {"displayName": {"$eq": "agent"}})
    expected = f"Unsupported filter field; filter on one of [{', '.join(sorted(_FIELDS))}]."
    assert got == ("ValidationException", expected), f"a displayName filter was refused with {got!r}"
    got = _refusal(ad, {"domain": {"$prefix": sample["domain"][:1]}})
    assert got == ("ValidationException", "'domain' takes one of [$eq, $in, $ne]."), (
        f"$prefix on domain was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
