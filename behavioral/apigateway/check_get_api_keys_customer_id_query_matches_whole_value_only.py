"""get-api-keys-customer-id-query-matches-whole-value-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-api-keys-customer-id-query-matches-whole-value-only"
GROUP = "api-keys"
SERVICES = ["apigateway"]


def _gone_ok(undo):
    """A cleanup that tolerates only the key already being gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _listed(ag, **query) -> list[dict]:
    """Every API key GetApiKeys returns for ``query``, across all pages."""
    found: list[dict] = []
    for page in ag.get_paginator("get_api_keys").paginate(**query):
        found.extend(page.get("items", []))
    return found


def _own_ids_for(ag, own: set[str], *, want: set[str], budget_s: float = 60.0, **query):
    """Poll the listing until the keys of ``own`` it returns equal ``want``; return all items."""
    deadline = time.monotonic() + budget_s
    while True:
        items = _listed(ag, **query)
        got = {k["id"] for k in items} & own
        if got == want:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetApiKeys{query!r} returned {len(got)} of this run's keys, expected "
                f"{len(want)}; the extra or missing ones were {sorted(got ^ want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetApiKeys?customerId= returns only keys whose customerId equals the value: not a longer
    value it prefixes, not another customer's, and it follows an UpdateApiKey that moves a key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/sell-api-as-saas-on-aws-marketplace.html
    """
    ag = ctx.client("apigateway")
    prefix = ctx.unique_name("sim2real-cid-")
    customer = ctx.unique_name("sim2real-buyer-")
    longer = customer + "-extra"
    other = ctx.unique_name("sim2real-other-")

    plan = [("a", customer), ("b", customer), ("c", longer), ("d", other), ("e", None)]
    ids: dict[str, str] = {}
    for label, cid in plan:
        kwargs = {"name": f"{prefix}-{label}", "enabled": True,
                  "tags": {"sim2real": CHECK}}
        if cid is not None:
            kwargs["customerId"] = cid
        key_id = ag.create_api_key(**kwargs)["id"]
        ctx.on_cleanup(_gone_ok(lambda k=key_id: ag.delete_api_key(apiKey=k)))
        ids[label] = key_id
    own = set(ids.values())

    # Positive control: the name-prefix listing sees all five keys.
    _own_ids_for(ag, own, want=own, nameQuery=prefix)

    matched = _own_ids_for(ag, own, want={ids["a"], ids["b"]}, customerId=customer)
    stray = [k for k in matched if k.get("customerId") != customer]
    assert stray == [], (
        f"customerId={customer!r} also returned keys of other customers: "
        f"{[k.get('customerId') for k in stray]!r}"
    )
    by_id = {k["id"]: k for k in matched}
    assert by_id[ids["a"]].get("name") == f"{prefix}-a", (
        f"the matched key carried name {by_id[ids['a']].get('name')!r}, expected {prefix + '-a'!r}"
    )

    _own_ids_for(ag, own, want={ids["c"]}, customerId=longer)
    _own_ids_for(ag, own, want={ids["d"]}, customerId=other)

    # The customerId filter composes with the name filter.
    _own_ids_for(ag, own, want={ids["b"]}, customerId=customer, nameQuery=f"{prefix}-b")

    ag.update_api_key(apiKey=ids["b"], patchOperations=[
        {"op": "replace", "path": "/customerId", "value": other}])
    moved = ag.get_api_key(apiKey=ids["b"])
    assert moved.get("customerId") == other, (
        f"GetApiKey reported customerId {moved.get('customerId')!r} after the update, "
        f"expected {other!r}"
    )
    _own_ids_for(ag, own, want={ids["a"]}, customerId=customer)
    _own_ids_for(ag, own, want={ids["b"], ids["d"]}, customerId=other)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
