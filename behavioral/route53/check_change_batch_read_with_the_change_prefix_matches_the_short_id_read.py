"""change-batch-read-with-the-change-prefix-matches-the-short-id-read."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError
from botocore.handlers import fix_route53_ids

from behavioral_harness import tags

CHECK = "change-batch-read-with-the-change-prefix-matches-the-short-id-read"
GROUP = "change-history"
SERVICES = ["route53"]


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


def _wipe(r53, zone_id: str, apex: str) -> None:
    """Delete the zone's own records but its apex NS and SOA, then the zone itself."""
    gone = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if gone:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": gone})
    r53.delete_hosted_zone(Id=zone_id)


def _listed_ids(r53, zone_id: str) -> list:
    return [
        s["ChangeId"]
        for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
            HostedZoneId=zone_id
        )
        for s in page["ChangeBatchSummaries"]
    ]


def _summary_and_changes(answer: dict) -> tuple:
    summary = answer["ChangeBatchSummary"]
    changes = sorted(
        (c["Action"], c["ResourceRecordSet"]["Name"], c["ResourceRecordSet"]["Type"])
        for c in answer["ChangeBatch"]["Changes"]
    )
    return summary["ChangeId"], summary["ChangeCount"], summary.get("Comment"), changes


def _await(read, done, what: str, budget_s: float = 120.0):
    """Repeat ``read()`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f} s; last read {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetHostedZoneChangeBatch takes the change id ChangeResourceRecordSets returns either with
    its /change/ prefix or without it, and both forms return the batch that was submitted.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZoneChangeBatch.html
    """
    r53 = ctx.client("route53")
    # A second client sends the ids exactly as given, so the prefixed form reaches the service.
    verbatim = ctx.client("route53")
    verbatim.meta.events.unregister("before-parameter-build.route53", fix_route53_ids)
    sent_paths: list[str] = []
    verbatim.meta.events.register(
        "before-send.route53.GetHostedZoneChangeBatch",
        lambda request, **_: sent_paths.append(request.url),
    )

    apex = f"{ctx.unique_name('sim2real-behav-cpfx-').lower()}.example.test."
    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "prefixed change ids", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _wipe(r53, z, apex), "NoSuchHostedZone"))

    submitted = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": "two records",
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": f"a.{apex}", "Type": "A", "TTL": 60,
                        "ResourceRecords": [{"Value": "192.0.2.31"}],
                    },
                },
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": f"b.{apex}", "Type": "TXT", "TTL": 60,
                        "ResourceRecords": [{"Value": '"held"'}],
                    },
                },
            ],
        },
    )
    full_id = submitted["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/[A-Z0-9]+", full_id), f"change id {full_id!r}"
    short_id = full_id[len("/change/"):]

    _await(
        lambda: _listed_ids(r53, zone_id),
        lambda listed: short_id in listed,
        "the submitted change listed in the zone's history",
    )

    prefixed = verbatim.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=full_id)
    assert sent_paths and sent_paths[-1].endswith(f"/changebatches/%2Fchange%2F{short_id}"), (
        f"the prefixed read was sent as {sent_paths!r}"
    )
    bare = verbatim.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=short_id)
    assert sent_paths[-1].endswith(f"/changebatches/{short_id}"), (
        f"the short-id read was sent as {sent_paths[-1]!r}"
    )

    expected = (
        short_id,
        2,
        "two records",
        [("CREATE", f"a.{apex}", "A"), ("CREATE", f"b.{apex}", "TXT")],
    )
    assert _summary_and_changes(prefixed) == expected, (
        f"read by the prefixed id: {_summary_and_changes(prefixed)!r}"
    )
    assert _summary_and_changes(bare) == expected, (
        f"read by the short id: {_summary_and_changes(bare)!r}"
    )
    assert prefixed["ChangeBatch"] == bare["ChangeBatch"], (
        f"the two forms returned different batches: {prefixed['ChangeBatch']!r} "
        f"and {bare['ChangeBatch']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
