"""put-intent-definition-with-every-type-disabled-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-intent-definition-with-every-type-disabled-rejected"
GROUP = "validation"
SERVICES = ["customer-profiles"]

_TYPES = ["PRICE_SENSITIVITY", "UPGRADE_UPSELL_PROPENSITY"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _codes(cp, domain: str, profile_id: str) -> dict:
    got = cp.batch_get_intent_for_profile(
        DomainName=domain, IntentDomain="DEFAULT", Intents=_TYPES,
        KeyName="_profileId", KeyValues=[profile_id],
    )
    assert got["Intents"] == [], f"a profile with no activity got intents {got['Intents']!r}"
    return {e["IntentType"]: e["Code"] for e in got["Errors"]}


def _deadline(ctx, seconds: float) -> float:
    """A monotonic deadline ``seconds`` away, capped by the check's remaining budget."""
    now = time.monotonic()
    left = ctx.time_left()
    if left is None:
        return now + seconds
    return now + min(seconds, max(15.0, left - 60.0))


def _converges(ctx, cp, domain: str, profile_id: str, want: dict) -> None:
    """Poll profile lookups until they report ``want`` per type, within the check's budget."""
    deadline = _deadline(ctx, 60.0)
    while True:
        seen = _codes(cp, domain, profile_id)
        if seen == want:
            return
        assert time.monotonic() < deadline, f"profile lookups reported {seen!r}, expected {want!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An intent definition must enable at least one type: a put that disables every type is refused,
    and the stored definition and the types a profile lookup treats as enabled stay as they were.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpoff-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))

    profile_id = cp.create_profile(DomainName=domain, FirstName="Mary", LastName="Major")["ProfileId"]
    ctx.on_cleanup(_teardown(lambda: cp.delete_profile(DomainName=domain, ProfileId=profile_id),
                             "ResourceNotFoundException"))
    assert len(profile_id) == 32 and all(c in "0123456789abcdef" for c in profile_id), (
        f"CreateProfile returned a ProfileId of length {len(profile_id)} outside [a-f0-9]{{32}}"
    )

    one_on = [{"PriceSensitivityConfig": {"Enabled": True}},
              {"UpgradeUpsellPropensityConfig": {"Enabled": False}}]
    cp.put_intent_definition(DomainName=domain, IntentDomain="DEFAULT", Intents=one_on)
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_intent_definition(DomainName=domain, IntentDomain="DEFAULT"),
        "ResourceNotFoundException"))
    before = cp.get_intent_definition(DomainName=domain, IntentDomain="DEFAULT")
    _converges(ctx, cp, domain, profile_id, {
        "PRICE_SENSITIVITY": "INSUFFICIENT_DATA", "UPGRADE_UPSELL_PROPENSITY": "INTENT_NOT_ENABLED",
    })

    all_off = [{"PriceSensitivityConfig": {"Enabled": False}},
               {"UpgradeUpsellPropensityConfig": {"Enabled": False}}]
    got = _refusal(lambda: cp.put_intent_definition(
        DomainName=domain, IntentDomain="DEFAULT", Intents=all_off))
    assert got == (
        "BadRequestException",
        "At least one intent type must be enabled. To disable all intents, use DeleteIntentDefinition.",
    ), f"all-disabled put gave {got!r}"

    after = cp.get_intent_definition(DomainName=domain, IntentDomain="DEFAULT")
    assert after["Intents"] == before["Intents"], (
        f"the refused put changed the stored intents from {before['Intents']!r} to {after['Intents']!r}"
    )
    assert after["LastUpdatedAt"] == before["LastUpdatedAt"], "the refused put advanced LastUpdatedAt"
    assert _codes(cp, domain, profile_id)["PRICE_SENSITIVITY"] == "INSUFFICIENT_DATA", (
        "after the refused put PRICE_SENSITIVITY must still be enabled for profile lookups"
    )

    swapped = [{"PriceSensitivityConfig": {"Enabled": False}},
               {"UpgradeUpsellPropensityConfig": {"Enabled": True}}]
    cp.put_intent_definition(DomainName=domain, IntentDomain="DEFAULT", Intents=swapped)
    _converges(ctx, cp, domain, profile_id, {
        "PRICE_SENSITIVITY": "INTENT_NOT_ENABLED", "UPGRADE_UPSELL_PROPENSITY": "INSUFFICIENT_DATA",
    })


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
