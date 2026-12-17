"""change-batch-summary-names-the-submitting-request."""
from __future__ import annotations

import re
import time
import uuid
from datetime import timedelta, timezone
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-summary-names-the-submitting-request"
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


def _remove_zone(r53, zone_id: str, apex: str) -> None:
    """Clear the records the check wrote, then delete the zone."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra += [
            {"Action": "DELETE", "ResourceRecordSet": rr}
            for rr in page["ResourceRecordSets"]
            if rr["Type"] not in ("NS", "SOA") or rr["Name"] != apex
        ]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _bounded_wait(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _until(ctx, read, ok, what: str):
    """Re-read until ``ok`` holds; raise naming the last answer when the wait runs out."""
    deadline = time.monotonic() + _bounded_wait(ctx, 240.0)
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {got!r}")
        time.sleep(2)


def _summaries(r53, zone_id: str, **window) -> list:
    pages = r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, SortOrder="ASCENDING", **window
    )
    return [s for page in pages for s in page["ChangeBatchSummaries"]]


def _stamp(moment) -> str:
    """An ISO 8601 UTC bound with microseconds, as the time-range parameters take it."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _served_at(answer):
    """The server time on a response's HTTP Date header, which has one-second resolution."""
    return parsedate_to_datetime(answer["ResponseMetadata"]["HTTPHeaders"]["date"])


def _txt(name: str, text: str) -> dict:
    return {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": f'"{text}"'}]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each change batch summary carries the request id, the submission time and the caller of
    the ChangeResourceRecordSets call that made it, and SubmittedAfter and SubmittedBefore
    select batches by that submission time.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    apex = f"{ctx.unique_name('sim2real-behav-batchsum-').lower()}.example."

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "batch summaries", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"zone id {zone_id!r}"
    change = re.fullmatch(r"/change/([A-Z0-9]+)", created["ChangeInfo"]["Id"])
    assert change, f"creation change id {created['ChangeInfo']['Id']!r}"
    creation_id = change.group(1)

    submitted = []
    previous = created
    for label in ("first", "second"):
        answer = r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": f"{label} batch",
                "Changes": [{"Action": "CREATE", "ResourceRecordSet": _txt(f"{label}.{apex}", label)}],
            },
        )
        info = answer["ChangeInfo"]
        short = info["Id"].rsplit("/", 1)[-1]
        assert info["Id"] == f"/change/{short}" and short.isalnum(), f"change id {info['Id']!r}"
        request_id = answer["ResponseMetadata"]["RequestId"]
        assert request_id, f"no request id on the change answer {answer['ResponseMetadata']!r}"
        # The batch was submitted no earlier than the answer before it was served and no later
        # than its own answer, on the server's clock at the Date header's one-second resolution.
        window = (_served_at(previous), _served_at(answer) + timedelta(seconds=1))
        submitted.append((short, window, request_id))
        # The next batch goes in only once this one is applied, so the two submissions are apart.
        previous = _until(
            ctx,
            lambda cid=info["Id"]: r53.get_change(Id=cid),
            lambda got: got["ChangeInfo"]["Status"] == "INSYNC",
            f"the {label} batch reaching INSYNC",
        )

    wanted = [creation_id] + [s[0] for s in submitted]
    every = _until(
        ctx,
        lambda: _summaries(r53, zone_id),
        lambda got: [s["ChangeId"] for s in got] == wanted,
        "the creation batch and both record batches listed in order",
    )
    by_id = {s["ChangeId"]: s for s in every}
    for short, (after, before), request_id in submitted:
        summary = by_id[short]
        assert summary.get("RequestId") == request_id, (
            f"summary of {short!r} has RequestId {summary.get('RequestId')!r}, the call answered {request_id!r}"
        )
        assert after <= summary["SubmittedAt"] < before, (
            f"summary of {short!r} has SubmittedAt {summary['SubmittedAt']!r}, outside the call's "
            f"window from {after!r} to {before!r}"
        )
        assert summary.get("SubmittedBy") == caller, (
            f"summary of {short!r} has SubmittedBy {summary.get('SubmittedBy')!r}, expected the caller"
        )
        assert summary["Operation"] == "ChangeResourceRecordSets", f"summary {summary!r}"

    first_at, second_at = (by_id[s[0]]["SubmittedAt"] for s in submitted)
    assert second_at > first_at, f"the second batch's time {second_at!r} is not after {first_at!r}"
    middle = first_at + (second_at - first_at) / 2

    later = [s["ChangeId"] for s in _summaries(r53, zone_id, SubmittedAfter=_stamp(middle))]
    assert later == [submitted[1][0]], f"batches submitted after the midpoint {later!r}"
    earlier = [s["ChangeId"] for s in _summaries(r53, zone_id, SubmittedBefore=_stamp(middle))]
    assert earlier == wanted[:2], f"batches submitted before the midpoint {earlier!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
