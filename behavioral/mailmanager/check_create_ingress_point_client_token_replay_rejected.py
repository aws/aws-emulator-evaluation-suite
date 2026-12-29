"""create-ingress-point-client-token-replay-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-client-token-replay-rejected"
GROUP = "ingress-idempotency"
SERVICES = ["mailmanager"]

_ACTIVE_BUDGET_S = 300.0
_GONE_BUDGET_S = 240.0
_REPLAY_REFUSAL = ("ConflictException", "Invalid request due to idempotency validation")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found code counts as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_ingress_point_and_wait(mm, ingress_point_id: str):
    """Delete the ingress point, then read it until AWS answers not-found."""

    def run_undo() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_point_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + _GONE_BUDGET_S
        while True:
            try:
                mm.get_ingress_point(IngressPointId=ingress_point_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"ingress point still readable {_GONE_BUDGET_S}s after delete")
            time.sleep(2.0)

    return run_undo


def _replay_refusal(mm, ctx, request: dict) -> tuple[str, str]:
    """The (code, message) a replayed create answers; an accepted replay is deleted, then raises."""
    try:
        accepted = mm.create_ingress_point(**request)["IngressPointId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_delete_ingress_point_and_wait(mm, accepted))
    raise AssertionError(f"the replayed create was accepted and answered an id of {len(accepted)} chars")


def _poll_active(mm, ingress_point_id: str, budget_s: float) -> dict:
    """GetIngressPoint until the status leaves provisioning; raises unless it is ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_point_id)
        if got["Status"] not in ("PROVISIONING", "UPDATING"):
            assert got["Status"] == "ACTIVE", f"ingress point settled in {got['Status']!r}, not ACTIVE"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ingress point still {got['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _ids_named(mm, name: str, ctx) -> list[str]:
    """Every listed ingress point id carrying ``name``, paging to the end of the listing."""
    ids: list[str] = []
    token = None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        ids += [p["IngressPointId"] for p in page["IngressPoints"] if p["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return ids
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ran out of time paging ListIngressPoints")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateIngressPoint replayed with its ClientToken and identical parameters is refused with
    ConflictException, while the first ingress point provisions and once it is ACTIVE, and the
    refusal adds nothing: one ingress point under the name, its creation time unchanged.
    """
    mm = ctx.client("mailmanager")
    label = [{"Key": "sim2real", "Value": "ingress-token-replay"}]

    rule_set_id = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-behav-mm-tokrs-"),
        Rules=[{"Name": "discard", "Actions": [{"Drop": {}}]}],
        Tags=label,
    )["RuleSetId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_rule_set(RuleSetId=rule_set_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"rs-[a-z0-9]+", rule_set_id), f"RuleSetId of {len(rule_set_id)} chars lacks the rs- form"

    traffic_policy_id = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-behav-mm-toktp-"),
        PolicyStatements=[{
            "Conditions": [{"StringExpression": {
                "Evaluate": {"Attribute": "RECIPIENT"},
                "Operator": "ENDS_WITH",
                "Values": ["@example.net"],
            }}],
            "Action": "DENY",
        }],
        DefaultAction="DENY",
        Tags=label,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_traffic_policy(TrafficPolicyId=traffic_policy_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"tp-[a-z0-9]+", traffic_policy_id), (
        f"TrafficPolicyId of {len(traffic_policy_id)} chars lacks the tp- form"
    )

    name = ctx.unique_name("sim2real-behav-mm-tokip-")
    request = {
        "ClientToken": str(uuid.uuid4()),
        "IngressPointName": name,
        "Type": "OPEN",
        "RuleSetId": rule_set_id,
        "TrafficPolicyId": traffic_policy_id,
        "TlsPolicy": "REQUIRED",
        "Tags": label,
    }

    first_id = mm.create_ingress_point(**request)["IngressPointId"]
    ctx.on_cleanup(_delete_ingress_point_and_wait(mm, first_id))
    assert re.fullmatch(r"inp-[a-z0-9]+", first_id), f"IngressPointId of {len(first_id)} chars lacks the inp- form"

    early = _replay_refusal(mm, ctx, request)
    assert early == _REPLAY_REFUSAL, f"a replay while provisioning answered {early!r}"

    left = ctx.time_left()
    budget = _ACTIVE_BUDGET_S if left is None else max(30.0, min(_ACTIVE_BUDGET_S, left - 120))
    active = _poll_active(mm, first_id, budget)
    assert active["IngressPointName"] == name, f"read back name {active['IngressPointName']!r}, sent {name!r}"

    late = _replay_refusal(mm, ctx, request)
    assert late == _REPLAY_REFUSAL, f"a replay once ACTIVE answered {late!r}"

    after = mm.get_ingress_point(IngressPointId=first_id)
    assert after["Status"] == "ACTIVE", f"after the refused replay the ingress point is {after['Status']!r}"
    assert after["CreatedTimestamp"] == active["CreatedTimestamp"], (
        f"the refused replay re-created the ingress point: created {active['CreatedTimestamp']!r} "
        f"then {after['CreatedTimestamp']!r}"
    )

    deadline = time.monotonic() + 60.0
    while True:  # a listing may trail the create
        listed = _ids_named(mm, name, ctx)
        if listed or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert listed == [first_id], (
        f"ListIngressPoints holds {len(listed)} ingress point(s) under the replayed name, expected one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
