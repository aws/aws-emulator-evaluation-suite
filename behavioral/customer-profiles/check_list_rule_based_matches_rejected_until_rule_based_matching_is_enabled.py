"""list-rule-based-matches-rejected-until-rule-based-matching-is-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-based-matches-rejected-until-rule-based-matching-is-enabled"
GROUP = "state"
SERVICES = ["customer-profiles"]

_TAG = {"sim2real": "list-rule-based-matches-rejected-until-rule-based-matching-is-enabled"}
_NOT_ENABLED = ("BadRequestException", "ListRuleBasedMatches failed due to Rule Based Matching not enabled")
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) that ``fn`` raises; an unexpected success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _matching_status(cp, domain: str):
    return (cp.get_domain(DomainName=domain).get("RuleBasedMatching") or {}).get("Status")


def _listing_or_refusal(cp, domain: str):
    """The ListRuleBasedMatches page, or the (code, message) it is refused with."""
    try:
        return cp.list_rule_based_matches(DomainName=domain, MaxResults=10)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert got == _NOT_ENABLED, f"ListRuleBasedMatches after enabling was refused with {got!r}"
        return got


def _until(read, done, what: str, ctx):
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRuleBasedMatches is refused on a domain without rule-based matching, answers an empty
    MatchIds list once UpdateDomain enables it, and is refused again after matching is disabled.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cprbm-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=14, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    got = _refusal(lambda: cp.list_rule_based_matches(DomainName=domain))
    assert got == _NOT_ENABLED, f"ListRuleBasedMatches before enabling answered {got!r}"
    assert _matching_status(cp, domain) is None, "a domain created without rule-based matching reports a status"

    updated = cp.update_domain(DomainName=domain, RuleBasedMatching=_MATCHING)
    assert updated["RuleBasedMatching"]["Enabled"] is True, f"UpdateDomain echoed {updated['RuleBasedMatching']!r}"

    listed = _until(
        lambda: _listing_or_refusal(cp, domain),
        lambda r: isinstance(r, dict),
        "ListRuleBasedMatches accepted after enabling",
        ctx,
    )
    assert listed.get("MatchIds") == [], f"a domain with no profiles listed matches {listed.get('MatchIds')!r}"
    assert "NextToken" not in listed, "an empty match list carried a NextToken"

    cp.update_domain(DomainName=domain, RuleBasedMatching={"Enabled": False})
    _until(
        lambda: (cp.get_domain(DomainName=domain).get("RuleBasedMatching") or {}).get("Enabled"),
        lambda e: e is not True,
        "rule-based matching read back as not enabled",
        ctx,
    )
    again = _refusal(lambda: cp.list_rule_based_matches(DomainName=domain))
    assert again == _NOT_ENABLED, f"ListRuleBasedMatches after disabling answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
