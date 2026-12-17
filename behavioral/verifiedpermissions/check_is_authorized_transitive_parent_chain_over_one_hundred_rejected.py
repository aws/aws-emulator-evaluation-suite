"""is-authorized-transitive-parent-chain-over-one-hundred-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "is-authorized-transitive-parent-chain-over-one-hundred-rejected"
GROUP = "hierarchy-limits"
SERVICES = ["verifiedpermissions"]

_LIMIT = 100
_TOO_MANY = "Could not process the given entities: Entity Id has too many parents, up to 100 allowed"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, decision {answer.get('decision')!r}")


def _nested_groups(depth: int) -> list[dict]:
    """A member of tier0, where each tierN group is a member of tierN+1, ``depth`` tiers in all."""
    items = [{
        "identifier": {"entityType": "Member", "entityId": "reader"},
        "parents": [{"entityType": "Tier", "entityId": "tier0"}],
    }]
    for level in range(depth - 1):
        items.append({
            "identifier": {"entityType": "Tier", "entityId": f"tier{level}"},
            "parents": [{"entityType": "Tier", "entityId": f"tier{level + 1}"}],
        })
    return items


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A principal reaching 100 groups through a nested chain is authorized via the topmost one,
    and a chain of 101 is refused: the parent limit counts transitive parents, not direct ones.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/quotas.html
    """
    avp = ctx.client("verifiedpermissions")
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-chain-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy_store(policyStoreId=store),
                             "ResourceNotFoundException"))

    top = f"tier{_LIMIT - 1}"
    statement = (f'permit(principal in Tier::"{top}", action == Action::"open", '
                 'resource == Vault::"ledger");')
    policy = avp.create_policy(
        policyStoreId=store, definition={"static": {"statement": statement}}
    )["policyId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy(policyStoreId=store, policyId=policy),
                             "ResourceNotFoundException"))

    def ask(entity_list):
        return avp.is_authorized(
            policyStoreId=store,
            principal={"entityType": "Member", "entityId": "reader"},
            action={"actionType": "Action", "actionId": "open"},
            resource={"entityType": "Vault", "entityId": "ledger"},
            entities={"entityList": entity_list},
        )

    # A new policy can take a moment to reach the authorization path.
    deadline = time.monotonic() + 60
    while True:
        try:
            at_limit = ask(_nested_groups(_LIMIT))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            at_limit = {"decision": None, "error": exc.response["Error"]["Code"]}
        if at_limit["decision"] == "ALLOW" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert at_limit["decision"] == "ALLOW", (
        f"a principal 100 tiers below {top!r} should be allowed, got {at_limit!r}")
    assert at_limit["determiningPolicies"] == [{"policyId": policy}], (
        f"the permit on the topmost tier should decide, got {at_limit['determiningPolicies']!r}")
    assert at_limit["errors"] == [], f"an accepted request reported {at_limit['errors']!r}"

    broken = _nested_groups(_LIMIT)
    broken[50]["parents"] = []
    severed = ask(broken)
    assert severed["decision"] == "DENY", (
        f"with tier49 no longer under tier50 the topmost tier is unreachable, got {severed!r}")
    assert severed["determiningPolicies"] == [], (
        f"a DENY cites no policy, got {severed['determiningPolicies']!r}")

    over = _refusal(lambda: ask(_nested_groups(_LIMIT + 1)))
    assert over == ("ValidationException", _TOO_MANY), (
        f"101 transitive parents with one direct parent should be refused, got {over!r}")

    again = ask(_nested_groups(_LIMIT))
    assert again["decision"] == "ALLOW", (
        f"the 100-tier chain should still be allowed after the refusal, got {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
