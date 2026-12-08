"""get-similar-profiles-rejects-the-search-profiles-key-name."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-similar-profiles-rejects-the-search-profiles-key-name"
GROUP = "identity-resolution"
SERVICES = ["customer-profiles"]

_EMAIL_RULE = {
    "Enabled": True,
    "MatchingRules": [{"Rule": ["EmailAddress"]}],
    "MaxAllowedRuleLevelForMatching": 1,
    "AttributeTypesSelector": {"AttributeMatchingModel": "ONE_TO_ONE", "EmailAddress": ["EmailAddress"]},
}


def _delete_quietly_if_gone(undo):
    """Cleanup that tolerates only ResourceNotFoundException; any other failure raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _group_of(ctx, read, members):
    """Re-issue ``read`` until its ProfileIds equal ``members``; fails on a refusal or the deadline."""
    stop = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    seen = None
    while True:
        try:
            seen = read()
            if set(seen.get("ProfileIds", [])) == members:
                return seen
        except ClientError as exc:
            seen = exc.response["Error"]
            if seen["Code"] == "BadRequestException":
                raise AssertionError(f"the lookup itself was refused: {seen!r}") from exc
        if time.monotonic() >= stop:
            raise AssertionError(f"the match group never became {sorted(members)!r}; last answer {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSimilarProfiles takes SearchKey ProfileId or MatchId: the `_profileId` key name that
    SearchProfiles uses is refused as invalid input, while ProfileId finds the same group."""
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpkey-")
    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=7, RuleBasedMatching=_EMAIL_RULE, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: cp.delete_domain(DomainName=domain)))

    mail = f"{domain[-8:]}.member@example.com"
    first = cp.create_profile(DomainName=domain, FirstName="Mary", LastName="Major", EmailAddress=mail)["ProfileId"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: cp.delete_profile(DomainName=domain, ProfileId=first)))
    second = cp.create_profile(DomainName=domain, FirstName="Mary", LastName="Major", EmailAddress=mail)["ProfileId"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: cp.delete_profile(DomainName=domain, ProfileId=second)))

    def lookup(key):
        return cp.get_similar_profiles(
            DomainName=domain, MatchType="RULE_BASED_MATCHING", SearchKey=key, SearchValue=first
        )

    control = _group_of(ctx, lambda: lookup("ProfileId"), {first, second})
    match_id = control.get("MatchId")
    assert isinstance(match_id, str) and len(match_id) == 32, f"control MatchId {match_id!r}"

    code, message = _refusal(lambda: lookup("_profileId"))
    assert code == "BadRequestException", f"SearchKey _profileId gave {code!r}: {message!r}"
    assert message == "GetSimilarProfiles failed due to invalid input", f"refusal message {message!r}"

    # The refused lookup changed nothing: the group and its id read the same afterwards.
    again = lookup("ProfileId")
    assert set(again.get("ProfileIds", [])) == {first, second}, f"group after the refusal {again.get('ProfileIds')!r}"
    assert again.get("MatchId") == match_id, f"MatchId moved to {again.get('MatchId')!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
