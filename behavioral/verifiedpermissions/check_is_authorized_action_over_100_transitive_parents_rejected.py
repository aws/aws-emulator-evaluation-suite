"""is-authorized-action-over-100-transitive-parents-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "is-authorized-action-over-100-transitive-parents-rejected"
GROUP = "limits"
SERVICES = ["verifiedpermissions"]

# Model pattern and length of policy store, policy and template identifiers.
_ID = re.compile(r"[a-zA-Z0-9/_-]{1,200}")


def _schema(groups: int) -> dict:
    """Action ship is a direct member of ``groups`` tier groups; action hold is in none."""
    actions = {f"tier{i}": {} for i in range(groups)}
    applies = {"principalTypes": ["Clerk"], "resourceTypes": ["Crate"]}
    actions["ship"] = {"memberOf": [{"id": f"tier{i}"} for i in range(groups)], "appliesTo": applies}
    actions["hold"] = {"appliesTo": applies}
    return {"Depot": {"entityTypes": {"Clerk": {}, "Crate": {}}, "actions": actions}}


def _store(ctx, avp, groups: int) -> str:
    """A policy store holding the ``groups`` schema and one policy on group tier0."""
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-behav-actpar-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    assert _ID.fullmatch(store), f"policyStoreId of length {len(store)} is off the model pattern"
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store))
    avp.put_schema(policyStoreId=store, definition={"cedarJson": json.dumps(_schema(groups))})
    avp.create_policy(
        policyStoreId=store,
        definition={"static": {
            "statement": 'permit(principal, action in Depot::Action::"tier0", resource);'
        }},
    )
    return store


def _decide(avp, store: str, action: str) -> dict:
    return avp.is_authorized(
        policyStoreId=store,
        principal={"entityType": "Depot::Clerk", "entityId": "c-1"},
        action={"actionType": "Depot::Action", "actionId": action},
        resource={"entityType": "Depot::Crate", "entityId": "k-1"},
    )


def _settled(avp, store: str, action: str, done, budget_s: float = 90.0):
    """Polls IsAuthorized until ``done(answer)`` holds for a decision or an error tuple.

    A new store answers not-found, then decides on its schema once that takes effect.
    """
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = _decide(avp, store, action)
            answer = (got["decision"], got["determiningPolicies"], got["errors"])
        except ClientError as exc:
            answer = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"IsAuthorized did not settle within {budget_s}s; last {answer!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """IsAuthorized allows an action in 100 action groups through a group policy; once a schema
    puts an action in 101 groups, the fixed per-action parent quota, every request in that store
    is refused with ValidationException, though PutSchema stored it.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/quotas.html
    """
    avp = ctx.client("verifiedpermissions")
    at_limit = _store(ctx, avp, 100)
    over_limit = _store(ctx, avp, 101)

    allowed = _settled(avp, at_limit, "ship", lambda a: a[0] == "ALLOW")
    assert len(allowed[1]) == 1 and allowed[2] == [], (
        f"ship in 100 groups was allowed with {allowed!r}, expected one determining policy"
    )

    want = (
        "ValidationException",
        "Could not process the given entities: Entity Id has too many parents, up to 100 allowed",
    )
    refused = _settled(avp, over_limit, "ship", lambda a: a[0] == "ValidationException")
    assert refused == want, f"ship in 101 groups gave {refused!r}, expected {want!r}"

    stored = json.loads(avp.get_schema(policyStoreId=over_limit)["schema"])
    sent = _schema(101)
    assert stored == sent, (
        f"GetSchema holds {len(stored.get('Depot', {}).get('actions', {}))} actions, "
        f"expected the {len(sent['Depot']['actions'])} PutSchema accepted"
    )

    # Schema actions join every request's entities, so the over-limit action fails them all.
    other = _settled(avp, over_limit, "hold", lambda a: a[0] == "ValidationException")
    assert other == want, f"hold, in no group, on the 101-group store gave {other!r}"

    control = _settled(avp, at_limit, "hold", lambda a: a[0] != "ResourceNotFoundException")
    assert control == ("DENY", [], []), (
        f"hold, in no group, on the 100-group store gave {control!r}, expected an empty DENY"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
