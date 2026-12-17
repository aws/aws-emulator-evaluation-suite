"""policy-entity-id-past-200-bytes-matches-whole-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-entity-id-past-200-bytes-matches-whole-id"
GROUP = "limits"
SERVICES = ["verifiedpermissions"]

# Model pattern and length of policy store, policy and template identifiers.
_ID = re.compile(r"[a-zA-Z0-9/_-]{1,200}")

_ACTION = {"actionType": "Ledger::Action", "actionId": "audit"}
_RESOURCE = {"entityType": "Ledger::Book", "entityId": "main"}


def _decide(avp, store: str, principal_id: str) -> dict:
    return avp.is_authorized(
        policyStoreId=store,
        principal={"entityType": "Ledger::Clerk", "entityId": principal_id},
        action=_ACTION,
        resource=_RESOURCE,
    )


def _until_allowed(avp, store: str, principal_id: str, budget_s: float = 60.0) -> dict:
    """Polls IsAuthorized until a just-created policy takes effect; raises on timeout."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _decide(avp, store, principal_id)
            if last["decision"] == "ALLOW":
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no ALLOW within {budget_s}s; last answer {last!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A policy naming a principal entity ID of 201 bytes is stored and matched on the whole ID:
    that principal is allowed, while its 200-byte prefix and a 202-byte extension are denied.
    """
    avp = ctx.client("verifiedpermissions")
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-behav-entid-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    assert _ID.fullmatch(store), f"policyStoreId of length {len(store)} is off the model pattern"
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store))

    prefix = "k" * 200
    long_id = prefix + "z"
    statement = (
        f'permit(principal == Ledger::Clerk::"{long_id}", '
        'action == Ledger::Action::"audit", resource);'
    )
    created = avp.create_policy(policyStoreId=store, definition={"static": {"statement": statement}})
    policy = created["policyId"]
    assert _ID.fullmatch(policy), f"policyId of length {len(policy)} is off the model pattern"
    assert policy != store, "CreatePolicy returned the policy store's own ID as the policy ID"
    assert created["principal"] == {"entityType": "Ledger::Clerk", "entityId": long_id}, (
        f"CreatePolicy echoed principal of entity ID length "
        f"{len(created['principal'].get('entityId', ''))}, expected the {len(long_id)}-byte ID"
    )

    stored = avp.get_policy(policyStoreId=store, policyId=policy)
    stored_id = stored["principal"]["entityId"]
    assert stored_id == long_id, (
        f"GetPolicy returned an entity ID of {len(stored_id)} bytes, expected {len(long_id)}"
    )
    assert stored["definition"]["static"]["statement"] == statement, (
        "GetPolicy returned a statement that differs from the one stored"
    )

    allowed = _until_allowed(avp, store, long_id)
    assert allowed["determiningPolicies"] == [{"policyId": policy}], (
        f"the 201-byte principal was allowed by {allowed['determiningPolicies']!r}, "
        f"expected only its own policy"
    )
    assert allowed["errors"] == [], f"evaluation errors for the 201-byte ID: {allowed['errors']!r}"

    for label, other in (("200-byte prefix", prefix), ("202-byte extension", long_id + "z")):
        denied = _decide(avp, store, other)
        assert denied["decision"] == "DENY" and denied["determiningPolicies"] == [], (
            f"the {label} of the policy's entity ID got {denied['decision']!r} from "
            f"{denied['determiningPolicies']!r}, expected an empty DENY"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
