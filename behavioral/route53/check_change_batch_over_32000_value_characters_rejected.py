"""change-batch-over-32000-value-characters-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-over-32000-value-characters-rejected"
GROUP = "request-limits"
SERVICES = ["route53"]

_LIMIT = 32000
_VALUE_LEN = 200
_PER_NAME = 20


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


def _own_sets(r53, zone_id: str, apex: str) -> list:
    return [
        rr
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if rr["Name"] != apex
    ]


def _clear_and_delete(r53, zone_id: str, apex: str) -> None:
    """Delete the check's record sets one per request, then the zone."""
    for rr in _own_sets(r53, zone_id, apex):
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr}]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _txt_sets(apex: str, tag: str, total: int) -> list:
    """TXT record sets whose quoted values add up to exactly ``total`` characters."""
    values = []
    remaining = total
    while remaining:
        size = min(_VALUE_LEN, remaining) if remaining - _VALUE_LEN != 1 else _VALUE_LEN + 1
        body = f"{tag}{len(values):04d}"
        values.append('"' + body + "x" * (size - 2 - len(body)) + '"')
        remaining -= size
    assert sum(len(v) for v in values) == total, "the built values miss the wanted total"
    return [
        {
            "Name": f"{tag}{n}.{apex}",
            "Type": "TXT",
            "TTL": 300,
            "ResourceRecords": [{"Value": v} for v in values[i:i + _PER_NAME]],
        }
        for n, i in enumerate(range(0, len(values), _PER_NAME))
    ]


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _submit(r53, zone_id: str, action: str, sets: list):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": rr} for rr in sets]},
    )


def _chars(sets: list) -> int:
    return sum(len(v["Value"]) for rr in sets for v in rr["ResourceRecords"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change batch whose Value elements hold 32,000 characters is applied and one with 32,001 is
    refused whole with InvalidChangeBatch; an UPSERT counts each character twice, so 16,001
    characters upserted are refused where 16,000 are applied.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-valuechars-').lower()}.example."
    zone_id = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()), HostedZoneConfig={"Comment": "value characters"}
    )["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _clear_and_delete(r53, zone_id, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"zone id {zone_id!r}"

    at_limit = _txt_sets(apex, "full", _LIMIT)
    _submit(r53, zone_id, "CREATE", at_limit)
    stored = {rr["Name"]: rr for rr in _own_sets(r53, zone_id, apex)}
    assert _chars(stored.values()) == _LIMIT, f"the zone holds {_chars(stored.values())} value characters"

    over = _txt_sets(apex, "over", _LIMIT + 1)
    code, msg = _refused(lambda: _submit(r53, zone_id, "CREATE", over))
    assert code == "InvalidChangeBatch", f"{_LIMIT + 1} characters created gave {code!r}: {msg!r}"
    assert msg == f"[RDATA character limit of {_LIMIT} exceeded.]", f"InvalidChangeBatch message {msg!r}"

    half_over = _txt_sets(apex, "up", _LIMIT // 2 + 1)
    code, msg = _refused(lambda: _submit(r53, zone_id, "UPSERT", half_over))
    assert code == "InvalidChangeBatch", f"{_LIMIT // 2 + 1} characters upserted gave {code!r}: {msg!r}"
    assert msg == f"[RDATA character limit of {_LIMIT} exceeded.]", f"InvalidChangeBatch message {msg!r}"

    after_refusals = {rr["Name"] for rr in _own_sets(r53, zone_id, apex)}
    assert after_refusals == set(stored), (
        f"a refused batch changed the zone: it lists {sorted(after_refusals)!r}"
    )

    half = _txt_sets(apex, "up", _LIMIT // 2)
    _submit(r53, zone_id, "UPSERT", half)
    upserted = [rr for rr in _own_sets(r53, zone_id, apex) if rr["Name"].startswith("up")]
    assert _chars(upserted) == _LIMIT // 2, f"the upsert stored {_chars(upserted)} value characters"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
