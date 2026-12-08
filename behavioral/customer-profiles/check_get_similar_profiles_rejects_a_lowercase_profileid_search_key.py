"""get-similar-profiles-rejects-a-lowercase-profileid-search-key."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-similar-profiles-rejects-a-lowercase-profileid-search-key"
GROUP = "validation"
SERVICES = ["customer-profiles"]

_EMAIL = "shared.inbox@example.org"


def _refusal(call):
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_domain(cp, domain: str) -> None:
    try:
        cp.delete_domain(DomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSimilarProfiles takes the search key ProfileId with its exact casing: `profileId` is
    refused as invalid input while the same lookup keyed `ProfileId` returns the match group.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-sim-")
    cp.create_domain(
        DomainName=domain,
        DefaultExpirationDays=7,
        RuleBasedMatching={
            "Enabled": True,
            "MatchingRules": [{"Rule": ["EmailAddress"]}],
            "AttributeTypesSelector": {
                "AttributeMatchingModel": "ONE_TO_ONE",
                "EmailAddress": ["PersonalEmailAddress"],
            },
            "ConflictResolution": {"ConflictResolvingModel": "RECENCY"},
            "MaxAllowedRuleLevelForMatching": 1,
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_domain(cp, domain))

    ids = []
    for first, last in (("Martha", "Rivera"), ("Paulo", "Santos")):
        pid = cp.create_profile(
            DomainName=domain, FirstName=first, LastName=last, PersonalEmailAddress=_EMAIL
        )["ProfileId"]
        assert len(pid) == 32 and set(pid) <= set("0123456789abcdef"), f"ProfileId shape: {pid!r}"
        ids.append(pid)

    # Matching runs as profiles are ingested; wait for the domain's first match group.
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    pause = 2.0
    while not cp.list_rule_based_matches(DomainName=domain)["MatchIds"]:
        if time.monotonic() > deadline:
            raise AssertionError("the two profiles never formed a rule-based match group")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)

    def lookup(key: str):
        return cp.get_similar_profiles(
            DomainName=domain, MatchType="RULE_BASED_MATCHING", SearchKey=key, SearchValue=ids[0]
        )

    control = lookup("ProfileId")
    assert set(control["ProfileIds"]) == set(ids), (
        f"the ProfileId lookup returned {len(control['ProfileIds'])} profile(s), not the two matched ones"
    )

    got = _refusal(lambda: lookup("profileId"))
    assert got == ("BadRequestException", "GetSimilarProfiles failed due to invalid input"), (
        f"a lowercase profileId search key gave {got!r}"
    )

    again = lookup("ProfileId")
    assert again["MatchId"] == control["MatchId"] and set(again["ProfileIds"]) == set(ids), (
        "the match group changed after the refused lookup"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
