"""hosted-zone-creation-change-accepted-pending-and-recorded-empty."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-zone-creation-change-accepted-pending-and-recorded-empty"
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


def _until(ctx, read, done, what: str):
    """Re-read until ``done(answer)``, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 60.0)
    while True:
        answer = read()
        if done(answer):
            return answer
        assert time.monotonic() < deadline, f"{what} never held; last answer {answer!r}"
        time.sleep(2)


def _batch_or_none(r53, zone_id: str, change_id: str):
    try:
        return r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=change_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchChange":
            return None
        raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateHostedZone accepts its change as PENDING; GetChange of that id settles INSYNC, and an
    ADVANCED zone's history records the same id as a CreateHostedZone batch with no changes.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateHostedZone.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-born-').lower()}.test."
    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real creation change", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))

    accepted = created["ChangeInfo"]
    assert accepted["Status"] == "PENDING", (
        f"CreateHostedZone answered its change as {accepted['Status']!r}, expected 'PENDING'"
    )
    change_id = accepted["Id"]
    bare = change_id.split("/")[-1]
    assert change_id == f"/change/{bare}", f"ChangeInfo.Id {change_id!r} is not a /change/ path"

    settled = _until(
        ctx,
        lambda: r53.get_change(Id=change_id)["ChangeInfo"],
        lambda info: info["Status"] == "INSYNC",
        "the zone's creation change reaching INSYNC",
    )
    assert settled["Id"] == change_id, f"GetChange answered for {settled['Id']!r}, asked {change_id!r}"
    assert settled["SubmittedAt"] == accepted["SubmittedAt"], (
        f"GetChange SubmittedAt {settled['SubmittedAt']!r}, creation said {accepted['SubmittedAt']!r}"
    )

    recorded = _until(
        ctx,
        lambda: _batch_or_none(r53, zone_id, bare),
        lambda answer: answer is not None,
        "the creation batch appearing in the zone's history",
    )
    summary = recorded["ChangeBatchSummary"]
    got = (summary["ChangeId"], summary["Operation"], summary["ChangeCount"])
    assert got == (bare, "CreateHostedZone", 0), (
        f"the creation batch summary reads {got!r}, expected ({bare!r}, 'CreateHostedZone', 0)"
    )
    assert recorded["ChangeBatch"]["Changes"] == [], (
        f"the creation batch lists changes {recorded['ChangeBatch']['Changes']!r}, expected none"
    )
    again = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
    assert again == "INSYNC", f"a settled change read back as {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
