"""list-rule-based-matches-returns-the-match-of-two-profiles-sharing-an-email."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-based-matches-returns-the-match-of-two-profiles-sharing-an-email"
GROUP = "matching"
SERVICES = ["customer-profiles"]

_TAG = {"sim2real": "list-rule-based-matches-returns-the-match-of-two-profiles-sharing-an-email"}
_MATCHING = {
    "Enabled": True,
    "MatchingRules": [{"Rule": ["EmailAddress"]}],
    "MaxAllowedRuleLevelForMatching": 1,
    "MaxAllowedRuleLevelForMerging": 1,
    "AttributeTypesSelector": {"AttributeMatchingModel": "ONE_TO_ONE", "EmailAddress": ["PersonalEmailAddress"]},
    "ConflictResolution": {"ConflictResolvingModel": "RECENCY"},
}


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


def _match_ids(cp, domain: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"DomainName": domain, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_rule_based_matches(**kwargs)
        ids.extend(page.get("MatchIds", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _until(read, done, what: str, ctx):
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two profiles sharing a personal email in a domain whose rule matches on EmailAddress
    yield one rule-based match listed by ListRuleBasedMatches; a third, distinct profile adds none.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpmatch-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=14, RuleBasedMatching=_MATCHING, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    _until(
        lambda: (cp.get_domain(DomainName=domain).get("RuleBasedMatching") or {}).get("Status"),
        lambda s: s == "ACTIVE",
        "rule-based matching ACTIVE",
        ctx,
    )

    for first, last, email in (
        ("Jane", "Doe", "jane@example.com"),
        ("Jane", "Doe", "jane@example.com"),
        ("John", "Doe", "john@example.com"),
    ):
        pid = cp.create_profile(
            DomainName=domain, FirstName=first, LastName=last, PersonalEmailAddress=email
        )["ProfileId"]
        assert len(pid) == 32 and all(c in "0123456789abcdef" for c in pid), f"ProfileId shape: {pid!r}"

    ids = _until(lambda: _match_ids(cp, domain), lambda m: len(m) > 0, "a rule-based match listed", ctx)
    assert len(ids) == 1, f"two profiles sharing one email produced {len(ids)} matches"
    assert 1 <= len(ids[0]) <= 255, f"MatchId outside its documented length: {ids[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
