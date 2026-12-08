"""rule-based-matching-groups-profiles-sharing-every-rule-attribute."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-based-matching-groups-profiles-sharing-every-rule-attribute"
GROUP = "state"
SERVICES = ["customer-profiles"]

_SHARED_EMAIL = "doe.household@example.com"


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


def _wait_for_match_ids(ctx, cp, domain: str) -> list:
    """Poll ListRuleBasedMatches, backing off from 2 s, until the domain reports a match id."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    pause = 2.0
    while True:
        ids = cp.list_rule_based_matches(DomainName=domain, MaxResults=100)["MatchIds"]
        if ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"no rule-based match id appeared in domain {domain!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Rule-based matching puts two profiles sharing both rule attributes in one match group, which
    GetSimilarProfiles returns under a listed MatchId, and leaves out a profile differing in one.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/how-rule-based-identity-resolution-works.html
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-rbm-")

    cp.create_domain(
        DomainName=domain,
        DefaultExpirationDays=7,
        RuleBasedMatching={
            "Enabled": True,
            "MatchingRules": [{"Rule": ["EmailAddress", "LastName"]}],
            "AttributeTypesSelector": {
                "AttributeMatchingModel": "ONE_TO_ONE",
                "EmailAddress": ["PersonalEmailAddress"],
            },
            "ConflictResolution": {"ConflictResolvingModel": "RECENCY"},
            "MaxAllowedRuleLevelForMatching": 1,
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    def _profile(first: str, last: str) -> str:
        pid = cp.create_profile(
            DomainName=domain, FirstName=first, LastName=last, PersonalEmailAddress=_SHARED_EMAIL
        )["ProfileId"]
        assert len(pid) == 32 and all(c in "0123456789abcdef" for c in pid), (
            f"CreateProfile returned a ProfileId of unexpected shape: {pid!r}"
        )
        return pid

    first = _profile("Jane", "Doe")
    second = _profile("John", "Doe")
    outsider = _profile("Richard", "Roe")

    match_ids = _wait_for_match_ids(ctx, cp, domain)

    similar = cp.get_similar_profiles(
        DomainName=domain, MatchType="RULE_BASED_MATCHING", SearchKey="ProfileId", SearchValue=first
    )
    group = set(similar["ProfileIds"])
    assert group == {first, second}, (
        f"the match group holds {len(group)} profile(s); expected exactly the two sharing email and "
        f"last name (first in it: {first in group}, second: {second in group}, outsider: {outsider in group})"
    )
    assert similar["MatchType"] == "RULE_BASED_MATCHING", f"MatchType was {similar['MatchType']!r}"
    assert similar["RuleLevel"] == 1, f"the group matched at rule level {similar['RuleLevel']!r}, not 1"
    assert similar["MatchId"] in match_ids, (
        f"GetSimilarProfiles named a MatchId that ListRuleBasedMatches does not list ({len(match_ids)} listed)"
    )

    by_match = cp.get_similar_profiles(
        DomainName=domain, MatchType="RULE_BASED_MATCHING", SearchKey="MatchId", SearchValue=similar["MatchId"]
    )
    assert set(by_match["ProfileIds"]) == group, (
        f"looking the group up by its MatchId returned {len(by_match['ProfileIds'])} profile(s), "
        f"not the same two (first in it: {first in by_match['ProfileIds']}, second: {second in by_match['ProfileIds']})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
