"""get-policy-returns-each-member-create-policy-set."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-policy-returns-each-member-create-policy-set"
GROUP = "relation"
SERVICES = ["verifiedpermissions"]

_STATIC = 'forbid(principal == Clinic::Nurse::"kim", action == Clinic::Action::"prescribe", resource == Clinic::Ward::"north");'
_TEMPLATE = 'permit(principal == ?principal, action == Clinic::Action::"chart", resource == ?resource);'
_KIM = {"entityType": "Clinic::Nurse", "entityId": "kim"}
_LEE = {"entityType": "Clinic::Nurse", "entityId": "lee"}
_NORTH = {"entityType": "Clinic::Ward", "entityId": "north"}
_SOUTH = {"entityType": "Clinic::Ward", "entityId": "south"}
_ID = r"[a-zA-Z0-9-/_]{1,200}"


def _drop(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _dates(got: dict, made: dict, what: str) -> None:
    """GetPolicy's dates are timezone-aware, ordered, and the ones CreatePolicy returned."""
    created, updated = got["createdDate"], got["lastUpdatedDate"]
    assert isinstance(created, datetime.datetime) and created.tzinfo is not None, (
        f"{what} createdDate reads {created!r}"
    )
    assert isinstance(updated, datetime.datetime) and updated >= created, (
        f"{what} lastUpdatedDate reads {updated!r} against createdDate {created!r}"
    )
    assert (created, updated) == (made["createdDate"], made["lastUpdatedDate"]), (
        f"{what} dates read {(created, updated)!r}, CreatePolicy returned "
        f"{(made['createdDate'], made['lastUpdatedDate'])!r}"
    )


def _decide(avp, store_id: str, principal: dict, action: str, resource: dict,
            want: tuple[str, list[str]]) -> tuple[str, list[str]]:
    """(decision, determining policy ids) for one request, polled until it is ``want``.

    A new store and its policies reach the decision path eventually, so the poll waits for the
    expected answer and reports a store not yet found as its error code.
    """
    deadline = time.monotonic() + 60
    while True:
        try:
            got = avp.is_authorized(
                policyStoreId=store_id, principal=principal,
                action={"actionType": "Clinic::Action", "actionId": action}, resource=resource,
            )
            answer = (got["decision"], sorted(p["policyId"] for p in got["determiningPolicies"]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            answer = (exc.response["Error"]["Code"], [])
        if answer == want or time.monotonic() > deadline:
            return answer
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetPolicy returns, member by member, the definition, name and store CreatePolicy set for a static and
    a template-linked policy, with scope derived from it, and IsAuthorized decides by those policies.
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description="sim2real get policy store",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(_ID, store_id), f"policyStoreId has shape {store_id!r}"

    name = "name/" + ctx.unique_name("sim2real-forbid-")
    static = avp.create_policy(
        policyStoreId=store_id, name=name,
        definition={"static": {"statement": _STATIC, "description": "no prescribing in north"}},
    )
    sid = static["policyId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy(policyStoreId=store_id, policyId=sid),
                         "ResourceNotFoundException"))
    assert re.fullmatch(_ID, sid), f"policyId has shape {sid!r}"

    got = avp.get_policy(policyStoreId=store_id, policyId=sid)
    assert (got["policyStoreId"], got["policyId"], got.get("name")) == (store_id, sid, name), (
        f"GetPolicy returned store/id/name {(got['policyStoreId'], got['policyId'], got.get('name'))!r}"
    )
    assert got["definition"] == {"static": {"statement": _STATIC, "description": "no prescribing in north"}}, (
        f"GetPolicy returned definition {got['definition']!r}"
    )
    scope = (got["policyType"], got.get("effect"), got.get("principal"), got.get("resource"), got.get("actions"))
    want_scope = ("STATIC", "Forbid", _KIM, _NORTH, [{"actionType": "Clinic::Action", "actionId": "prescribe"}])
    assert scope == want_scope, f"GetPolicy derived type/effect/scope {scope!r}, expected {want_scope!r}"
    _dates(got, static, "the static policy's")

    template_id = avp.create_policy_template(policyStoreId=store_id, statement=_TEMPLATE)["policyTemplateId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_template(policyStoreId=store_id, policyTemplateId=template_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(_ID, template_id), f"policyTemplateId has shape {template_id!r}"
    linked_def = {"templateLinked": {"policyTemplateId": template_id, "principal": _LEE, "resource": _SOUTH}}
    linked = avp.create_policy(policyStoreId=store_id, definition=linked_def)
    lid = linked["policyId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy(policyStoreId=store_id, policyId=lid),
                         "ResourceNotFoundException"))
    assert re.fullmatch(_ID, lid), f"policyId has shape {lid!r}"

    got = avp.get_policy(policyStoreId=store_id, policyId=lid)
    assert (got["policyStoreId"], got["policyId"], got["policyType"]) == (store_id, lid, "TEMPLATE_LINKED"), (
        f"GetPolicy returned store/id/type {(got['policyStoreId'], got['policyId'], got['policyType'])!r}"
    )
    assert got["definition"] == linked_def, f"GetPolicy returned definition {got['definition']!r}"
    scope = (got.get("effect"), got.get("principal"), got.get("resource"), got.get("actions"))
    want_scope = ("Permit", _LEE, _SOUTH, [{"actionType": "Clinic::Action", "actionId": "chart"}])
    assert scope == want_scope, f"GetPolicy derived linked effect/scope {scope!r}, expected {want_scope!r}"
    _dates(got, linked, "the template-linked policy's")

    # A forbid that matches names itself as the deciding policy; a default deny names none.
    pairs = [
        ((_KIM, "prescribe", _NORTH), ("DENY", [sid])),
        ((_KIM, "prescribe", _SOUTH), ("DENY", [])),
        ((_LEE, "chart", _SOUTH), ("ALLOW", [lid])),
        ((_LEE, "chart", _NORTH), ("DENY", [])),
    ]
    for (principal, action, resource), want in pairs:
        answer = _decide(avp, store_id, principal, action, resource, want)
        assert answer == want, (
            f"{principal['entityId']} {action} {resource['entityId']} was decided {answer!r}, expected {want!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
