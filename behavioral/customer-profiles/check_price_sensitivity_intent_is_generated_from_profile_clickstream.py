"""price-sensitivity-intent-is-generated-from-profile-clickstream."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "price-sensitivity-intent-is-generated-from-profile-clickstream"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_TEMPLATE = "WebAnalytics-Clickstream"
_NOT_ENABLED = "This intent is not enabled for the domain. Enable the intent, and try again."
_REQUESTED = ["PRICE_SENSITIVITY", "LAST_SEARCH_INTENT", "UPGRADE_UPSELL_PROPENSITY"]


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


def _deadline(ctx, seconds: float) -> float:
    """A monotonic deadline ``seconds`` away, capped by the check's remaining budget."""
    now = time.monotonic()
    left = ctx.time_left()
    if left is None:
        return now + seconds
    return now + min(seconds, max(20.0, left - 60.0))


def _events(profile_id: str) -> list[dict]:
    """A short browsing session of someone hunting for a cheaper plan."""
    session = uuid.uuid4().hex
    start = int(time.time() * 1000) - 120_000
    page = "https://www.example.com/plans"
    rows = [
        ("page_view", {"Page": {"Title": "Compare plans", "Location": page}}),
        ("search", {"Page": {"Title": "Search", "Location": page + "/search"},
                    "Search": {"Query": "cheapest plan discount coupon"}}),
        ("element_click", {"Page": {"Title": "Compare plans", "Location": page},
                           "Element": {"Type": "button", "Text": "Sort by price: low to high",
                                       "Context": "Basic 9.99 per month, Plus 19.99 per month"}}),
        ("element_click", {"Page": {"Title": "Offers", "Location": page + "/offers"},
                           "Element": {"Type": "link", "Text": "View discounted plans",
                                       "Context": "Save 30 percent with a promo code"}}),
        ("page_view", {"Page": {"Title": "Discounted plans", "Location": page + "/sale"}}),
        ("search", {"Page": {"Title": "Search", "Location": page + "/search"},
                    "Search": {"Query": "promo code basic plan"}}),
    ]
    out = []
    for i, (kind, extra) in enumerate(rows):
        event = {
            "EventId": uuid.uuid4().hex,
            "EventType": kind,
            "EventTimestamp": start + i * 15_000,
            "Session": {"Id": session, "StartTimestamp": start},
            "User": {"ProfileId": profile_id},
        }
        event.update(extra)
        out.append(event)
    return out


def _stored_events(cp, domain: str, profile_id: str) -> int:
    count, token = 0, None
    while True:
        kw = {"DomainName": domain, "ObjectTypeName": _TEMPLATE, "ProfileId": profile_id,
              "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = cp.list_profile_objects(**kw)
        count += len(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return count


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A profile with enough recent clickstream gets a PRICE_SENSITIVITY level and a last-search phrase,
    while a type the definition disables is reported in Errors as not enabled, not generated.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/predictive-intents-get-started.html
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpint-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain, ObjectTypeName=_TEMPLATE, TemplateId=_TEMPLATE,
        Description="sim2real synthetic web activity", Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TEMPLATE),
        "ResourceNotFoundException"))

    profile_id = cp.create_profile(DomainName=domain, FirstName="Jane", LastName="Doe")["ProfileId"]
    ctx.on_cleanup(_teardown(lambda: cp.delete_profile(DomainName=domain, ProfileId=profile_id),
                             "ResourceNotFoundException"))
    assert len(profile_id) == 32 and all(c in "0123456789abcdef" for c in profile_id), (
        f"CreateProfile returned a ProfileId of length {len(profile_id)} outside [a-f0-9]{{32}}"
    )

    events = _events(profile_id)
    for event in events:
        put = cp.put_profile_object(DomainName=domain, ObjectTypeName=_TEMPLATE,
                                    Object=json.dumps(event))
        assert put.get("ProfileObjectUniqueKey"), f"PutProfileObject returned no unique key: {put!r}"

    deadline = _deadline(ctx, 60.0)
    while True:
        stored = _stored_events(cp, domain, profile_id)
        if stored >= len(events):
            break
        assert time.monotonic() < deadline, (
            f"only {stored} of {len(events)} clickstream objects listed on the profile"
        )
        time.sleep(2)

    put = cp.put_intent_definition(
        DomainName=domain, IntentDomain="DEFAULT",
        Intents=[{"PriceSensitivityConfig": {"Enabled": True}},
                 {"LastSearchIntentConfig": {"Enabled": True}},
                 {"UpgradeUpsellPropensityConfig": {"Enabled": False}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_intent_definition(DomainName=domain, IntentDomain="DEFAULT"),
        "ResourceNotFoundException"))
    assert put["IntentDomain"] == "DEFAULT", f"IntentDomain echoed {put['IntentDomain']!r}"

    deadline = _deadline(ctx, 150.0)
    delay = 2.0
    while True:
        got = cp.batch_get_intent_for_profile(
            DomainName=domain, IntentDomain="DEFAULT", Intents=_REQUESTED,
            KeyName="_profileId", KeyValues=[profile_id],
        )
        intents = {i["IntentType"]: i for i in got["Intents"]}
        errors = {e["IntentType"]: e for e in got["Errors"]}
        pending = [t for t in ("PRICE_SENSITIVITY", "LAST_SEARCH_INTENT")
                   if errors.get(t, {}).get("Code") == "INSUFFICIENT_DATA"]
        if not pending:
            break
        assert time.monotonic() < deadline, (
            f"{pending!r} still reported INSUFFICIENT_DATA for a profile with {stored} events"
        )
        time.sleep(delay)
        delay = min(delay * 2, 16.0)

    reported = [i["IntentType"] for i in got["Intents"]] + [e["IntentType"] for e in got["Errors"]]
    assert sorted(reported) == sorted(_REQUESTED), (
        f"each requested type must be reported exactly once; got {sorted(reported)!r}"
    )

    price = intents.get("PRICE_SENSITIVITY")
    assert price is not None, f"PRICE_SENSITIVITY was not generated; errors were {got['Errors']!r}"
    value = price.get("Value")
    assert isinstance(value, str) and 1 <= len(value) <= 255, (
        f"PRICE_SENSITIVITY Value was {value!r}, expected a classification of 1-255 chars"
    )
    assert "Summary" not in price, "PRICE_SENSITIVITY carried a Summary; a level type returns Value"

    last = intents.get("LAST_SEARCH_INTENT")
    assert last is not None, f"LAST_SEARCH_INTENT was not generated; errors were {got['Errors']!r}"
    summary = last.get("Summary")
    assert isinstance(summary, str) and 1 <= len(summary) <= 4000, (
        f"LAST_SEARCH_INTENT Summary was {summary!r}, expected a summary of 1-4000 chars"
    )
    assert "Value" not in last, "LAST_SEARCH_INTENT carried a Value; a text type returns Summary"

    upsell = errors.get("UPGRADE_UPSELL_PROPENSITY")
    assert upsell is not None and "UPGRADE_UPSELL_PROPENSITY" not in intents, (
        f"the disabled type must be in Errors only; intents={sorted(intents)!r}"
    )
    assert (upsell["Code"], upsell.get("Message")) == ("INTENT_NOT_ENABLED", _NOT_ENABLED), (
        f"disabled type reported {(upsell['Code'], upsell.get('Message'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
