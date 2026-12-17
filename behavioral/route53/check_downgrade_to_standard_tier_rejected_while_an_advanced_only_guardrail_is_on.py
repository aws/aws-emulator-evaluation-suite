"""downgrade-to-standard-tier-rejected-while-an-advanced-only-guardrail-is-on."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "downgrade-to-standard-tier-rejected-while-an-advanced-only-guardrail-is-on"
GROUP = "hosted-zone-tiers"
SERVICES = ["route53"]


def _expect_refusal(call):
    """The (Code, Message) pair ``call`` is refused with; raises if Route 53 accepts it."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, Route 53 answered {result!r}")


def _zone_view(r53, zone_id):
    """(tier, {guardrail: status}, change-history status) as GetHostedZone reports them."""
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    feats = zone["Features"]
    rails = {g["Name"]: g["Status"] for g in feats["ChangeGuardrails"]}
    return zone["Config"]["HostedZoneTier"], rails, feats["ChangeHistory"]["Status"]


def _await_tier(r53, zone_id, tier, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        view = _zone_view(r53, zone_id)
        if view[0] == tier:
            return view
        assert time.monotonic() < deadline, f"zone never reported tier {tier}; last view {view!r}"
        time.sleep(2)


def _remove_zone(r53, zone_id):
    try:
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACTIVE_DELEGATION_CHECK needs the ADVANCED tier, and while it is on a move back to STANDARD is
    refused and changes nothing; once it is off the move succeeds and the always-on guardrails stay on.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-tiers.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-tier')}.example.test."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real tier downgrade check"},
    )
    zone_id = made["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(lambda z=zone_id: _remove_zone(r53, z))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=made["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    tier, rails, history = _zone_view(r53, zone_id)
    assert (tier, rails.get("ACTIVE_DELEGATION_CHECK")) == ("STANDARD", "DISABLED"), (
        f"a new zone reads tier {tier!r} with guardrails {rails!r}")

    enable = [{"Name": "ACTIVE_DELEGATION_CHECK", "Status": "ENABLED"}]
    got = _expect_refusal(lambda: r53.update_hosted_zone_features(HostedZoneId=zone_id, ChangeGuardrails=enable))
    want = ("InvalidInput", "Feature ACTIVE_DELEGATION_CHECK is not available for tier STANDARD")
    assert got == want, f"enabling an ADVANCED-only guardrail on STANDARD gave {got!r}, expected {want!r}"

    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="ADVANCED")
    tier, rails, history = _await_tier(r53, zone_id, "ADVANCED")
    assert rails.get("ACTIVE_DELEGATION_CHECK") == "DISABLED", f"guardrails after the move to ADVANCED {rails!r}"

    r53.update_hosted_zone_features(HostedZoneId=zone_id, ChangeGuardrails=enable)
    tier, rails, history = _zone_view(r53, zone_id)
    assert rails.get("ACTIVE_DELEGATION_CHECK") == "ENABLED", f"guardrails on the ADVANCED zone {rails!r}"
    held = (tier, rails, history)

    got = _expect_refusal(lambda: r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="STANDARD"))
    want = ("InvalidInput", f"Hosted zone {zone_id} cannot change tier while ACTIVE_DELEGATION_CHECK "
            "is still enabled. Disable it before changing the tier.")
    assert got == want, f"moving to STANDARD with the guardrail on gave {got!r}, expected {want!r}"
    after = _zone_view(r53, zone_id)
    assert after == held, f"the refused tier change altered the zone: {after!r}, expected {held!r}"

    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "ACTIVE_DELEGATION_CHECK", "Status": "DISABLED"},
                          {"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="STANDARD")
    tier, rails, history = _await_tier(r53, zone_id, "STANDARD")
    expected = {
        "NS_FORMAT_CHECK": "ENABLED", "NS_DELEGATION_AUTHORITY_CHECK": "ENABLED",
        "NS_OCCLUSION_CHECK": "ENABLED", "ALIAS_TARGET_CHECK": "DISABLED",
        "ACTIVE_RECORD_CHECK": "DISABLED", "ACTIVE_DELEGATION_CHECK": "DISABLED",
    }
    assert rails == expected, f"guardrails after the move back to STANDARD {rails!r}, expected {expected!r}"
    assert history == "DISABLED", f"change history after the move back to STANDARD is {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
