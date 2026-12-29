"""create-ingress-point-naming-a-deleted-rule-set-or-traffic-policy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-naming-a-deleted-rule-set-or-traffic-policy-rejected"
GROUP = "ingress-point"
SERVICES = ["mailmanager"]

_SETTLE_S = 300.0
_DRAIN_S = 50.0
_LIST_S = 60.0
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _absent_ok(undo):
    """A cleanup for ``undo``; ResourceNotFoundException means done, any other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _remove_ingress(mm, ingress_id: str):
    """Delete an ingress point, then read it until AWS reports it not found."""

    def call() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        stop = time.monotonic() + _DRAIN_S
        while True:
            try:
                mm.get_ingress_point(IngressPointId=ingress_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"ingress point still readable {_DRAIN_S}s after its delete")
            time.sleep(2.0)

    return call


def _create_refused(ctx, mm, **request) -> tuple:
    """``(code, message)`` of a refused CreateIngressPoint; an accepted one is deleted and fails."""
    try:
        made = mm.create_ingress_point(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_remove_ingress(mm, made["IngressPointId"]))
    raise AssertionError(f"CreateIngressPoint was accepted with a deleted reference: {made!r}")


def _listed(mm, name: str) -> list:
    """The ListIngressPoints rows named ``name``, across every page."""
    rows, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        rows += [p for p in page.get("IngressPoints", []) if p["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return rows


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateIngressPoint refuses a rule set or a traffic policy that no longer exists, creating
    nothing, and the same request naming a live rule set and traffic policy then succeeds.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")

    def new_rule_set(label: str) -> str:
        rid = mm.create_rule_set(
            RuleSetName=ctx.unique_name(f"sim2real-mmref-{label}-"),
            Rules=[{"Actions": [{"Drop": {}}]}],
            Tags=_TAG,
        )["RuleSetId"]
        ctx.on_cleanup(_absent_ok(lambda r=rid: mm.delete_rule_set(RuleSetId=r)))
        return rid

    def new_policy(label: str) -> str:
        pid = mm.create_traffic_policy(
            TrafficPolicyName=ctx.unique_name(f"sim2real-mmref-{label}-"),
            PolicyStatements=[],
            DefaultAction="DENY",
            Tags=_TAG,
        )["TrafficPolicyId"]
        ctx.on_cleanup(_absent_ok(lambda p=pid: mm.delete_traffic_policy(TrafficPolicyId=p)))
        return pid

    live_rules, live_policy = new_rule_set("rs"), new_policy("tp")
    dead_rules, dead_policy = new_rule_set("rsx"), new_policy("tpx")
    mm.delete_rule_set(RuleSetId=dead_rules)
    mm.delete_traffic_policy(TrafficPolicyId=dead_policy)

    name = ctx.unique_name("sim2real-mmref-ip-")
    base = {"IngressPointName": name, "Type": "OPEN", "Tags": _TAG}

    got = _create_refused(ctx, mm, RuleSetId=dead_rules, TrafficPolicyId=live_policy, **base)
    assert got == ("ValidationException", "RuleSet does not exist"), (
        f"a deleted rule set was refused with {got!r}"
    )
    got = _create_refused(ctx, mm, RuleSetId=live_rules, TrafficPolicyId=dead_policy, **base)
    assert got == ("ValidationException", f"TrafficPolicy <{dead_policy}> does not exist"), (
        f"a deleted traffic policy was refused with {got!r}"
    )

    made = mm.create_ingress_point(RuleSetId=live_rules, TrafficPolicyId=live_policy, **base)
    control = made["IngressPointId"]
    ctx.on_cleanup(_remove_ingress(mm, control))

    stop = time.monotonic() + _SETTLE_S
    state = mm.get_ingress_point(IngressPointId=control)
    while state["Status"] in ("PROVISIONING", "UPDATING") and time.monotonic() < stop:
        time.sleep(2.0)
        state = mm.get_ingress_point(IngressPointId=control)
    assert state["Status"] == "ACTIVE", f"the control endpoint settled at {state['Status']!r}"
    assert (state["RuleSetId"], state["TrafficPolicyId"]) == (live_rules, live_policy), (
        "the control endpoint does not reference the live rule set and traffic policy it was given"
    )

    stop = time.monotonic() + _LIST_S
    rows = _listed(mm, name)
    while not rows and time.monotonic() < stop:
        time.sleep(2.0)
        rows = _listed(mm, name)
    assert [r["IngressPointId"] for r in rows] == [control], (
        f"{len(rows)} listed endpoints carry the refused requests' name; only the control should"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
