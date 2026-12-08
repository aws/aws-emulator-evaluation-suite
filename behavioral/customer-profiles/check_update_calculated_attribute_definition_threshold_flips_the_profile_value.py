"""update-calculated-attribute-definition-threshold-flips-the-profile-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-calculated-attribute-definition-threshold-flips-the-profile-value"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_NOT_FOUND = "ResourceNotFoundException"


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


def _wait_for(ctx, read, done, what: str, budget_s: float = 240.0):
    """Re-read until ``done(result)`` holds, bounded by the budget and the time the check has left."""
    deadline = time.monotonic() + max(20.0, min(budget_s, ctx.time_left() - 60.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read was {last!r}")
        time.sleep(2)


def _purchase(ref: str, purchase: str, spend: int) -> str:
    return json.dumps({"ref": ref, "purchase": purchase, "spend": str(spend)})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Raising a calculated attribute's threshold above a profile's total turns that profile's
    value from true to false and its new display name shows on the profile read, while the
    definition keeps its expression and statistic.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpthr-")
    otype = ctx.unique_name("sim2real_behav_spendrec_")
    attr = ctx.unique_name("sim2real-behav-bigspender-")
    ref = ctx.unique_name("sim2real-ref-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), _NOT_FOUND))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="spend records per customer reference",
        AllowProfileCreation=True,
        Fields={
            "ref": {"Source": "_source.ref", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "purchase": {"Source": "_source.purchase", "Target": "_profile.Attributes.purchase", "ContentType": "STRING"},
            "spend": {"Source": "_source.spend", "Target": "_profile.Attributes.spend", "ContentType": "NUMBER"},
        },
        Keys={
            "refKey": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["ref"]}],
            "purchaseKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["purchase"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype), _NOT_FOUND))

    cp.create_calculated_attribute_definition(
        DomainName=domain,
        CalculatedAttributeName=attr,
        DisplayName="spent over forty",
        AttributeDetails={"Attributes": [{"Name": "spend"}], "Expression": f"{{{otype}.spend}}"},
        Statistic="SUM",
        Conditions={"Range": {"Value": 30, "Unit": "DAYS"},
                    "Threshold": {"Value": "40", "Operator": "GREATER_THAN"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr),
        _NOT_FOUND))

    for purchase, spend in (("a", 25), ("b", 20)):
        cp.put_profile_object(
            DomainName=domain, ObjectTypeName=otype, Object=_purchase(ref, f"{ref}-{purchase}", spend))

    found = _wait_for(
        ctx,
        lambda: cp.search_profiles(DomainName=domain, KeyName="_account", Values=[ref])["Items"],
        lambda items: len(items) == 1,
        "one profile created from the spend records",
    )
    profile_id = found[0]["ProfileId"]
    assert re.fullmatch(r"[a-f0-9]{32}", profile_id), (
        f"profile id is not 32 lowercase hex characters: length {len(profile_id)}")

    def read_value():
        return cp.get_calculated_attribute_for_profile(
            DomainName=domain, ProfileId=profile_id, CalculatedAttributeName=attr)

    below = _wait_for(ctx, read_value, lambda r: r.get("Value") == "true",
                      "a total of 45 reading true against a threshold of greater than 40")
    assert below["DisplayName"] == "spent over forty", f"display name read {below['DisplayName']!r}"

    updated = cp.update_calculated_attribute_definition(
        DomainName=domain,
        CalculatedAttributeName=attr,
        DisplayName="spent over one hundred",
        Conditions={"Range": {"Value": 30, "Unit": "DAYS"},
                    "Threshold": {"Value": "100", "Operator": "GREATER_THAN"}},
    )
    assert updated["Conditions"]["Threshold"] == {"Value": "100", "Operator": "GREATER_THAN"}, (
        f"update answered threshold {updated['Conditions'].get('Threshold')!r}")

    definition = cp.get_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr)
    assert definition["Statistic"] == "SUM", f"statistic became {definition['Statistic']!r}"
    assert definition["AttributeDetails"]["Expression"] == f"{{{otype}.spend}}", (
        f"expression became {definition['AttributeDetails']['Expression']!r}")
    assert definition["Conditions"]["Threshold"] == {"Value": "100", "Operator": "GREATER_THAN"}, (
        f"definition read threshold {definition['Conditions'].get('Threshold')!r}")

    above = _wait_for(ctx, read_value, lambda r: r.get("Value") == "false",
                      "the same total of 45 reading false against greater than 100")
    assert above["DisplayName"] == "spent over one hundred", (
        f"the profile read kept display name {above['DisplayName']!r} after the update")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
