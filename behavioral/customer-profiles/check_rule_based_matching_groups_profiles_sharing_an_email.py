"""rule-based-matching-groups-profiles-sharing-an-email."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-based-matching-groups-profiles-sharing-an-email"
GROUP = "identity-resolution"
SERVICES = ["customer-profiles"]

_MATCHING = {
    "Enabled": True,
    "MatchingRules": [{"Rule": ["EmailAddress"]}],
    "MaxAllowedRuleLevelForMatching": 1,
    "AttributeTypesSelector": {
        "AttributeMatchingModel": "ONE_TO_ONE",
        "EmailAddress": ["EmailAddress"],
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Re-read until ``done(result)``; returns the result, or fails quoting the last read."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 60.0)
    last = None
    while True:
        try:
            last = read()
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] == "BadRequestException":
                raise AssertionError(f"{what}: the read was refused: {last!r}") from exc
        if not isinstance(last, dict) or "Code" not in last:
            if done(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last read {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An email matching rule puts the two profiles sharing an email in one match group, which
    GetSimilarProfiles returns by either member's ProfileId or by MatchId; an unmatched profile
    gets an empty group.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/how-rule-based-identity-resolution-works.html"""
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpmatch-")
    cp.create_domain(
        DomainName=domain,
        DefaultExpirationDays=7,
        RuleBasedMatching=_MATCHING,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    ready = _wait_for(
        ctx,
        lambda: cp.get_domain(DomainName=domain),
        lambda r: r.get("RuleBasedMatching", {}).get("Status") == "ACTIVE",
        "rule-based matching reaching ACTIVE",
    )
    assert ready["RuleBasedMatching"]["Enabled"] is True, f"matching config {ready['RuleBasedMatching']!r}"

    shared = f"{domain[-8:]}.shared@example.com"
    ids = {}
    for label, first, email in (
        ("a", "Jane", shared),
        ("b", "Jane", shared),
        ("c", "John", f"{domain[-8:]}.other@example.com"),
    ):
        pid = cp.create_profile(DomainName=domain, FirstName=first, LastName="Doe", EmailAddress=email)["ProfileId"]
        ctx.on_cleanup(
            _teardown(
                lambda p=pid: cp.delete_profile(DomainName=domain, ProfileId=p), "ResourceNotFoundException"
            )
        )
        ids[label] = pid

    def similar(key, value):
        return cp.get_similar_profiles(
            DomainName=domain, MatchType="RULE_BASED_MATCHING", SearchKey=key, SearchValue=value
        )

    pair = {ids["a"], ids["b"]}
    from_a = _wait_for(
        ctx,
        lambda: similar("ProfileId", ids["a"]),
        lambda r: set(r.get("ProfileIds", [])) == pair,
        "a match group of exactly the two profiles sharing an email",
    )
    match_id = from_a.get("MatchId")
    assert isinstance(match_id, str) and len(match_id) == 32, f"MatchId {match_id!r} is not a 32-character id"
    assert from_a["MatchType"] == "RULE_BASED_MATCHING", f"MatchType echoed as {from_a['MatchType']!r}"
    assert from_a.get("RuleLevel") == 1, f"the email rule is level 1, RuleLevel was {from_a.get('RuleLevel')!r}"
    assert "ConfidenceScore" not in from_a, f"a rule-based group carried ConfidenceScore {from_a['ConfidenceScore']!r}"

    listed, token = [], None
    while True:
        page = cp.list_rule_based_matches(DomainName=domain, **({"NextToken": token} if token else {}))
        listed.extend(page.get("MatchIds", []))
        token = page.get("NextToken")
        if not token:
            break
    assert listed == [match_id], f"ListRuleBasedMatches returned {listed!r}, expected only the group's MatchId"

    from_b = similar("ProfileId", ids["b"])
    assert from_b.get("MatchId") == match_id, f"the second member resolved to MatchId {from_b.get('MatchId')!r}"
    assert set(from_b.get("ProfileIds", [])) == pair, f"from the second member: {from_b.get('ProfileIds')!r}"

    by_match = similar("MatchId", match_id)
    assert set(by_match.get("ProfileIds", [])) == pair, f"by MatchId the group was {by_match.get('ProfileIds')!r}"

    alone = similar("ProfileId", ids["c"])
    assert alone.get("ProfileIds") == [], f"an unmatched profile returned group {alone.get('ProfileIds')!r}"
    assert "MatchId" not in alone, f"an unmatched profile returned MatchId {alone['MatchId']!r}"
    assert alone.get("MatchType") == "RULE_BASED_MATCHING", f"MatchType echoed as {alone.get('MatchType')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
