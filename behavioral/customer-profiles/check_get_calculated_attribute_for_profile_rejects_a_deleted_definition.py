"""get-calculated-attribute-for-profile-rejects-a-deleted-definition."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-calculated-attribute-for-profile-rejects-a-deleted-definition"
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


def _outcome(fn, name: str):
    """``("ok", value)`` when ``fn`` succeeds, else ``(code, message)`` with ``name`` masked as
    ``<name>``, so a poll keeps reading through a delete that has not reached every replica yet."""
    try:
        return "ok", fn().get("Value")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "").replace(name, "<name>")


def _names_for(cp, domain: str, profile_id: str) -> set:
    """Every calculated attribute name ListCalculatedAttributesForProfile returns, all pages."""
    names = set()
    kwargs = {"DomainName": domain, "ProfileId": profile_id, "MaxResults": 100}
    while True:
        page = cp.list_calculated_attributes_for_profile(**kwargs)
        names.update(item["CalculatedAttributeName"] for item in page["Items"])
        if not page.get("NextToken") or not page["Items"]:
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a calculated attribute definition is deleted, reading it for a profile is refused as
    not found and it leaves the profile's listing, while a sibling definition on the same
    profile still reads its total.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpdel-")
    otype = ctx.unique_name("sim2real_behav_ledger_")
    attr = ctx.unique_name("sim2real-behav-dropped-")
    ref = ctx.unique_name("sim2real-ref-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), _NOT_FOUND))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="ledger entries per customer reference",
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
    kept = ctx.unique_name("sim2real-behav-kept-")

    for name in (attr, kept):
        cp.create_calculated_attribute_definition(
            DomainName=domain,
            CalculatedAttributeName=name,
            AttributeDetails={"Attributes": [{"Name": "spend"}], "Expression": f"{{{otype}.spend}}"},
            Statistic="SUM",
            Conditions={"Range": {"Value": 30, "Unit": "DAYS"}},
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: cp.delete_calculated_attribute_definition(
                DomainName=domain, CalculatedAttributeName=n),
            _NOT_FOUND))

    cp.put_profile_object(DomainName=domain, ObjectTypeName=otype, Object=_purchase(ref, f"{ref}-x", 17))
    found = _wait_for(
        ctx,
        lambda: cp.search_profiles(DomainName=domain, KeyName="_account", Values=[ref])["Items"],
        lambda items: len(items) == 1,
        "one profile created from the ledger entry",
    )
    profile_id = found[0]["ProfileId"]
    assert re.fullmatch(r"[a-f0-9]{32}", profile_id), (
        f"profile id is not 32 lowercase hex characters: length {len(profile_id)}")

    def total(name):
        return cp.get_calculated_attribute_for_profile(
            DomainName=domain, ProfileId=profile_id, CalculatedAttributeName=name)

    for name in (attr, kept):
        _wait_for(ctx, lambda n=name: total(n), lambda r: r.get("Value") is not None and float(r["Value"]) == 17.0,
                  f"definition {name} reading the profile total of 17")
    assert {attr, kept} <= _names_for(cp, domain, profile_id), "the listing lacks a definition just read"

    cp.delete_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr)

    got = _wait_for(ctx, lambda: _outcome(lambda: total(attr), attr), lambda r: r[0] != "ok",
                    "the deleted definition being refused for the profile")
    assert got == (_NOT_FOUND, "Calculated attribute definition with name <name> not found"), f"refusal was {got!r}"

    names = _wait_for(ctx, lambda: _names_for(cp, domain, profile_id), lambda n: attr not in n,
                      "the deleted definition leaving the profile listing")
    assert kept in names, f"the sibling definition left the listing too: {sorted(names)[:5]!r}"
    still = total(kept)
    assert float(still["Value"]) == 17.0, f"the sibling definition now reads {still['Value']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
