"""deleting-policy-store-removes-its-alias."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-policy-store-removes-its-alias"
GROUP = "state"
SERVICES = ["verifiedpermissions"]

_USER = {"entityType": "Fleet::Pilot", "entityId": "ira"}
_ACTION = {"actionType": "Fleet::Action", "actionId": "board"}
_PLANE = {"entityType": "Fleet::Plane", "entityId": "p1"}


def _drop(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _store(ctx, avp, label: str) -> str:
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"}, description=f"sim2real {label}", tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", store_id), f"policyStoreId has shape {store_id!r}"
    pid = avp.create_policy(policyStoreId=store_id,
                            definition={"static": {"statement": "permit(principal, action, resource);"}})["policyId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy(policyStoreId=store_id, policyId=pid),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", pid), f"policyId has shape {pid!r}"
    return store_id


def _aliases(avp, **filt) -> list[str]:
    """Every alias name ListPolicyStoreAliases returns, optionally filtered by policy store."""
    kwargs = {"filter": filt} if filt else {}
    return [
        a["aliasName"]
        for page in avp.get_paginator("list_policy_store_aliases").paginate(**kwargs)
        for a in page["policyStoreAliases"]
    ]


def _until(probe, done, what: str):
    """Poll ``probe`` until ``done`` holds for its value; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + 90
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last value {value!r}")
        time.sleep(2)


def _outcome(fn):
    """('ok', result) or (code, message, resourceType, resourceId) for a call."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        r = exc.response
        return (r["Error"]["Code"], r["Error"].get("Message", ""), r.get("resourceType"), r.get("resourceId"))


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:negative-classes", "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a policy store removes its alias: GetPolicyStoreAlias and IsAuthorized through the alias
    then fail with ResourceNotFoundException, the alias leaves the listing, and its name is free at once.
    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-store-aliases-delete.html
    """
    avp = ctx.client("verifiedpermissions")
    first = _store(ctx, avp, "alias store a")
    short = ctx.unique_name("sim2real-gone-")
    alias = f"policy-store-alias/{short}"
    avp.create_policy_store_alias(aliasName=alias, policyStoreId=first)
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store_alias(aliasName=alias, deletionMode="HardDelete"),
                         "ResourceNotFoundException"))

    def ask():
        return _outcome(lambda: avp.is_authorized(policyStoreId=alias, principal=_USER, action=_ACTION,
                                                  resource=_PLANE)["decision"])

    allowed = _until(ask, lambda v: v == ("ok", "ALLOW"), "an ALLOW through the new alias")
    assert allowed == ("ok", "ALLOW"), f"IsAuthorized through the alias answered {allowed!r}"
    live = avp.get_policy_store_alias(aliasName=alias)
    assert (live["policyStoreId"], live["state"]) == (first, "Active"), (
        f"the alias reads {(live['policyStoreId'], live['state'])!r} before its store is deleted"
    )
    held = _until(lambda: _aliases(avp, policyStoreId=first), lambda v: alias in v,
                  "the alias listed under its live store")
    assert alias in held, f"the live store's listing lacks the alias: {held!r}"

    avp.delete_policy_store(policyStoreId=first)

    gone = (
        "ResourceNotFoundException", "Resource not found", "POLICY_STORE_ALIAS", short,
    )
    read = _until(lambda: _outcome(lambda: avp.get_policy_store_alias(aliasName=alias)),
                  lambda v: v[0] != "ok", "GetPolicyStoreAlias refusing the alias of the deleted store")
    assert read == gone, f"GetPolicyStoreAlias after the store's delete answered {read!r}, expected {gone!r}"

    decided = _until(ask, lambda v: v[0] != "ok", "IsAuthorized refusing the alias of the deleted store")
    assert decided[:2] == ("ResourceNotFoundException", "Resource not found"), (
        f"IsAuthorized through the alias of the deleted store answered {decided!r}"
    )

    listed = _until(lambda: _aliases(avp, policyStoreId=first), lambda v: alias not in v,
                    "the alias leaving the deleted store's listing")
    assert alias not in listed, f"the deleted store's listing still holds the alias: {listed!r}"
    everywhere = _until(lambda: _aliases(avp), lambda v: alias not in v,
                        "the alias leaving the unfiltered listing")
    assert alias not in everywhere, f"the unfiltered listing still holds the alias: {everywhere!r}"

    second = _store(ctx, avp, "alias store b")
    before = _aliases(avp, policyStoreId=second)
    assert alias not in before, f"the second store lists the alias before it is recreated: {before!r}"
    reused = avp.create_policy_store_alias(aliasName=alias, policyStoreId=second)
    assert (reused["aliasName"], reused["policyStoreId"]) == (alias, second), (
        f"recreating the freed alias name answered {(reused['aliasName'], reused['policyStoreId'])!r}"
    )
    now = _until(lambda: avp.get_policy_store_alias(aliasName=alias),
                 lambda v: v["policyStoreId"] == second, "the recreated alias resolving to the second store")
    assert now["state"] == "Active", f"the recreated alias reads state {now['state']!r}"
    moved = _until(lambda: _aliases(avp, policyStoreId=second), lambda v: alias in v,
                   "the recreated alias listed under the second store")
    assert alias in moved, f"the second store's listing lacks the recreated alias: {moved!r}"
    again = _until(ask, lambda v: v == ("ok", "ALLOW"), "an ALLOW through the recreated alias")
    assert again == ("ok", "ALLOW"), f"IsAuthorized through the recreated alias answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
