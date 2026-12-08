"""batch-get-calculated-attribute-sums-each-profiles-own-purchases."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-calculated-attribute-sums-each-profiles-own-purchases"
GROUP = "calculated-attributes"
SERVICES = ["customer-profiles"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s: float, what: str):
    """Re-read until ``done(result)``; raises naming ``what`` with the last result."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SUM calculated attribute read in one batch reports each profile the total of its own
    ingested objects, and an id the domain never held comes back in Errors, not as a value.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpsum-")
    otype = "Purchase"
    attr = ctx.unique_name("sim2real_spend_").replace("-", "_")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="synthetic purchases linked to a profile by its account number",
        Fields={
            "acct": {"Source": "_source.acct", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "receipt": {"Source": "_source.receipt", "Target": "_profile.Attributes.receipt", "ContentType": "STRING"},
            "spend": {"Source": "_source.spend", "Target": "_profile.Attributes.spend", "ContentType": "NUMBER"},
        },
        Keys={
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["acct"]}],
            "receiptKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["receipt"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype),
        "ResourceNotFoundException",
    ))

    created = cp.create_calculated_attribute_definition(
        DomainName=domain,
        CalculatedAttributeName=attr,
        DisplayName="total spend",
        AttributeDetails={"Attributes": [{"Name": "spend"}], "Expression": f"{{{otype}.spend}}"},
        Statistic="SUM",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr),
        "ResourceNotFoundException",
    ))
    assert created["CalculatedAttributeName"] == attr, f"create echoed name {created.get('CalculatedAttributeName')!r}"

    def _definition():
        r = cp.get_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr)
        assert r.get("Status") != "FAILED", f"the calculated attribute definition failed: {r!r}"
        return r

    _wait_for(
        _definition,
        lambda r: r.get("Status") == "COMPLETED",
        max(30.0, ctx.time_left() * 0.3),
        "definition Status COMPLETED",
    )

    accounts = {"Jane": ctx.unique_name("acct-a-"), "Paulo": ctx.unique_name("acct-b-")}
    profiles = {}
    for label, acct in accounts.items():
        pid = cp.create_profile(DomainName=domain, AccountNumber=acct, FirstName=label)["ProfileId"]
        assert len(pid) == 32 and all(c in "0123456789abcdef" for c in pid), (
            f"CreateProfile returned a ProfileId outside [a-f0-9]{{32}}: length {len(pid)}"
        )
        ctx.on_cleanup(_teardown(lambda p=pid: cp.delete_profile(DomainName=domain, ProfileId=p),
                                 "ResourceNotFoundException"))
        profiles[label] = pid

    purchases = [("Jane", 12), ("Jane", 30), ("Paulo", 7)]
    for n, (label, spend) in enumerate(purchases):
        cp.put_profile_object(
            DomainName=domain,
            ObjectTypeName=otype,
            Object=json.dumps({"acct": accounts[label], "receipt": f"r-{n}", "spend": spend}),
        )

    never = uuid.uuid4().hex
    ids = [profiles["Jane"], profiles["Paulo"], never]

    def _values():
        r = cp.batch_get_calculated_attribute_for_profile(
            DomainName=domain, CalculatedAttributeName=attr, ProfileIds=ids
        )
        return r, {v["ProfileId"]: v for v in r["CalculatedAttributeValues"]}

    want = {profiles["Jane"]: 42.0, profiles["Paulo"]: 7.0}
    resp, by_id = _wait_for(
        _values,
        lambda rv: all(p in rv[1] and float(rv[1][p]["Value"]) == t for p, t in want.items()),
        max(60.0, ctx.time_left() - 60.0),
        "per-profile sums 42 and 7",
    )

    for pid in want:
        got = by_id[pid]
        assert got["CalculatedAttributeName"] == attr, f"value names attribute {got.get('CalculatedAttributeName')!r}"
        assert got["DisplayName"] == "total spend", f"value carries DisplayName {got.get('DisplayName')!r}"
    assert never not in by_id, f"a profile id never created got a value: {by_id[never]!r}"
    errs = {e["ProfileId"]: e for e in resp["Errors"]}
    assert set(errs) == {never}, f"Errors named profile ids {sorted(errs)!r}; expected only the uncreated one"
    assert (errs[never]["Code"], errs[never]["Message"]) == ("404", "Profile was not found in domain"), (
        f"the uncreated profile's error entry was {errs[never]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
