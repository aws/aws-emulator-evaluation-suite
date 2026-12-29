"""deleted-listener-rule-reads-not-found-and-leaves-the-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-listener-rule-reads-not-found-and-leaves-the-listing'
GROUP = 'listener-rule-lifecycle'
SERVICES = ['vpc-lattice']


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60)))


def _await_active(ctx, vl, service_id: str) -> None:
    """A new service refuses listeners until it leaves CREATE_IN_PROGRESS."""
    until = _deadline(ctx, 180.0)
    while True:
        status = vl.get_service(serviceIdentifier=service_id)["status"]
        if status == "ACTIVE":
            return
        assert status == "CREATE_IN_PROGRESS" and time.monotonic() < until, (
            f"the service settled in status {status!r}, expected ACTIVE"
        )
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success fails, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rule_ids(vl, service_id: str, listener_id: str) -> set[str]:
    ids = set()
    for page in vl.get_paginator("list_rules").paginate(
        serviceIdentifier=service_id, listenerIdentifier=listener_id
    ):
        ids.update(r["id"] for r in page["items"])
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """After DeleteRule, GetRule, UpdateRule and a second DeleteRule on that rule fail with
    ResourceNotFoundException and ListRules drops it, while its sibling rule stays readable.
    """
    vl = ctx.client("vpc-lattice")
    labels = {"sim2real": CHECK}

    svc = vl.create_service(name=ctx.unique_name("sim2real-rgone-"), authType="NONE", tags=labels)
    ctx.on_cleanup(_teardown(lambda i=svc["id"]: vl.delete_service(serviceIdentifier=i),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"svc-[0-9a-z]{17}", svc["id"]), (
        f"CreateService answered id {svc['id']!r}, expected svc- and 17 lowercase alphanumerics"
    )
    _await_active(ctx, vl, svc["id"])

    listener = vl.create_listener(
        serviceIdentifier=svc["id"], name=ctx.unique_name("sim2real-rgone-"), protocol="HTTP",
        port=8080, defaultAction={"fixedResponse": {"statusCode": 404}}, tags=labels,
    )
    ctx.on_cleanup(_teardown(
        lambda s=svc["id"], i=listener["id"]: vl.delete_listener(
            serviceIdentifier=s, listenerIdentifier=i),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"listener-[0-9a-z]{17}", listener["id"]), (
        f"CreateListener answered id {listener['id']!r}, expected listener- and 17 lowercase "
        f"alphanumerics"
    )

    rules = {}
    for label, priority in (("doomed", 5), ("kept", 6)):
        rule = vl.create_rule(
            serviceIdentifier=svc["id"], listenerIdentifier=listener["id"],
            name=ctx.unique_name(f"sim2real-{label}-"), priority=priority,
            match={"httpMatch": {"pathMatch": {"match": {"prefix": f"/{label}"}}}},
            action={"fixedResponse": {"statusCode": 404}}, tags=labels,
        )
        ctx.on_cleanup(_teardown(
            lambda s=svc["id"], l=listener["id"], i=rule["id"]: vl.delete_rule(
                serviceIdentifier=s, listenerIdentifier=l, ruleIdentifier=i),
            "ResourceNotFoundException"))
        assert re.fullmatch(r"rule-[0-9a-z]{17}", rule["id"]), (
            f"CreateRule answered id {rule['id']!r}, expected rule- and 17 lowercase alphanumerics"
        )
        rules[label] = rule
    doomed, kept = rules["doomed"]["id"], rules["kept"]["id"]
    assert doomed != kept, f"both CreateRule calls answered the same id {doomed!r}"
    where = {"serviceIdentifier": svc["id"], "listenerIdentifier": listener["id"]}

    until = _deadline(ctx, 60.0)
    before = _rule_ids(vl, svc["id"], listener["id"])
    while not {doomed, kept} <= before and time.monotonic() < until:
        time.sleep(2)
        before = _rule_ids(vl, svc["id"], listener["id"])
    assert {doomed, kept} <= before, (
        f"ListRules lists {len(before)} rule(s) without both new rules before the delete"
    )

    vl.delete_rule(ruleIdentifier=doomed, **where)

    expected = ("ResourceNotFoundException", f"Rule {doomed} cannot be found.")
    until = _deadline(ctx, 60.0)
    while True:
        try:
            lingering = vl.get_rule(ruleIdentifier=doomed, **where)
        except ClientError as exc:
            read = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < until, (
            f"GetRule still reads the deleted rule at priority {lingering.get('priority')!r}"
        )
        time.sleep(2)
    assert read == expected, f"GetRule on the deleted rule raised {read!r}, expected {expected!r}"

    updated = _refusal(lambda: vl.update_rule(ruleIdentifier=doomed, priority=7, **where))
    assert updated == expected, (
        f"UpdateRule on the deleted rule raised {updated!r}, expected {expected!r}"
    )
    again = _refusal(lambda: vl.delete_rule(ruleIdentifier=doomed, **where))
    assert again == expected, (
        f"a second DeleteRule on the deleted rule raised {again!r}, expected {expected!r}"
    )

    until = _deadline(ctx, 60.0)
    after = _rule_ids(vl, svc["id"], listener["id"])
    while doomed in after and time.monotonic() < until:
        time.sleep(2)
        after = _rule_ids(vl, svc["id"], listener["id"])
    assert doomed not in after and kept in after, (
        f"after the delete ListRules lists the deleted rule: {doomed in after}, the kept rule: "
        f"{kept in after}"
    )
    survivor = vl.get_rule(ruleIdentifier=kept, **where)
    held = (survivor["priority"], survivor["match"]["httpMatch"]["pathMatch"]["match"])
    assert held == (6, {"prefix": "/kept"}), (
        f"the sibling rule reads priority {survivor['priority']!r} match {survivor['match']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
