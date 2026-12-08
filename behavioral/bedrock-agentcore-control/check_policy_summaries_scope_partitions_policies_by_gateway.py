"""policy-summaries-scope-partitions-policies-by-gateway."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-summaries-scope-partitions-policies-by-gateway"
GROUP = "listing"
SERVICES = ["bedrock-agentcore-control"]

_SETTLING = ("CREATING", "UPDATING", "DELETING")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, wanted_s: float) -> float:
    """A monotonic deadline of ``wanted_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    if left is not None:
        wanted_s = max(15.0, min(wanted_s, left - 45.0))
    return time.monotonic() + wanted_s


def _wait_for(read, done, *, until: float, what: str):
    """Re-read until ``done(value)``; raise naming the last value when the deadline passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what} did not converge; last read {value!r}")
        time.sleep(2)


def _gone(read, not_found: str, *, until: float, what: str) -> None:
    """Re-read until ``read()`` raises ``not_found``; any other error is re-raised."""
    while True:
        try:
            state = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"{what} still readable after its delete: {state!r}")
        time.sleep(2)


def _settle_and_delete(read_status, delete, *, until: float, what: str) -> None:
    """Wait out a settling status, delete once, then wait until the read is not found."""
    try:
        _wait_for(read_status, lambda s: s not in _SETTLING, until=until, what=what)
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(read_status, "ResourceNotFoundException", until=until, what=what)


def _word(ctx, prefix: str) -> str:
    """A unique name of letters, digits and underscores, as policy and engine names require."""
    return ctx.unique_name(prefix).replace("-", "_")[:48]


def _assert_form(value: str, pattern: str, what: str) -> None:
    """Fail unless ``value`` fully matches the documented ``pattern`` of ``what``."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} does not have the documented form"


def _summaries(control, engine_id: str, **filters) -> list[dict]:
    """Every policy summary of ``engine_id`` across all pages."""
    items, token = [], None
    while True:
        kwargs = dict(filters)
        if token:
            kwargs["nextToken"] = token
        page = control.list_policy_summaries(policyEngineId=engine_id, **kwargs)
        items.extend(page["policies"])
        token = page.get("nextToken")
        if not token:
            return items


def _gateway(ctx, control, role_arn: str) -> tuple[str, str]:
    """A READY gateway of the check's own, deleted at the end; returns (id, arn)."""
    name = ctx.unique_name("sim2real-psgw-")
    created = None
    for attempt in range(6):
        try:
            created = control.create_gateway(
                name=name, roleArn=role_arn, authorizerType="AWS_IAM",
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable yet; nothing to poll for that.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 5:
                raise
            time.sleep(2 ** attempt)
    gateway_id, gateway_arn = created["gatewayId"], created["gatewayArn"]
    ctx.on_cleanup(lambda gid=gateway_id: _settle_and_delete(
        lambda: control.get_gateway(gatewayIdentifier=gid)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gid),
        until=time.monotonic() + 240, what=f"gateway {gid}",
    ))
    _assert_form(gateway_id, rf"{re.escape(name)}-[0-9a-z]{{10}}", "gatewayId")
    _assert_form(
        gateway_arn,
        rf"arn:aws(|-cn|-us-gov):bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:"
        rf"gateway/{re.escape(gateway_id)}",
        "gatewayArn",
    )
    ready = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"), until=_deadline(ctx, 240), what="gateway status",
    )
    assert ready == "READY", f"gateway {name!r} ended {ready!r}, expected READY"
    return gateway_id, gateway_arn


def _policy(ctx, control, engine_id: str, gateway_arn: str) -> tuple[str, str]:
    """An ACTIVE policy permitting every action on ``gateway_arn``; returns (id, name)."""
    statement = f'permit(principal, action, resource == AgentCore::Gateway::"{gateway_arn}");'
    name = _word(ctx, "sim2realpsp")
    created = control.create_policy(
        policyEngineId=engine_id, name=name,
        definition={"cedar": {"statement": statement}},
        validationMode="IGNORE_ALL_FINDINGS",
    )
    policy_id = created["policyId"]
    ctx.on_cleanup(lambda pid=policy_id: _settle_and_delete(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=pid)["status"],
        lambda: control.delete_policy(policyEngineId=engine_id, policyId=pid),
        until=time.monotonic() + 120, what=f"policy {pid}",
    ))
    _assert_form(policy_id, rf"{re.escape(name)}-[a-z0-9_]{{10}}", "policyId")
    final = _wait_for(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"), until=_deadline(ctx, 120), what="policy status",
    )
    assert final == "ACTIVE", f"policy {policy_id!r} ended {final!r}, expected ACTIVE"
    return policy_id, name


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Scoped to a gateway ARN, ListPolicySummaries lists only that gateway's policies, pages of one
    collect every policy as metadata without definitions, and a deleted policy leaves both views.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-psgw-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    _, gw_a_arn = _gateway(ctx, control, role_arn)
    _, gw_b_arn = _gateway(ctx, control, role_arn)

    engine_name = _word(ctx, "sim2realpse")
    engine = control.create_policy_engine(name=engine_name, tags={"sim2real": CHECK})
    engine_id = engine["policyEngineId"]
    ctx.on_cleanup(lambda: _settle_and_delete(
        lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda: control.delete_policy_engine(policyEngineId=engine_id),
        until=time.monotonic() + 120, what=f"policy engine {engine_id}",
    ))
    _assert_form(engine_id, rf"{re.escape(engine_name)}-[a-z0-9_]{{10}}", "policyEngineId")
    engine_state = _wait_for(
        lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"), until=_deadline(ctx, 120), what="engine status",
    )
    assert engine_state == "ACTIVE", f"policy engine ended {engine_state!r}, expected ACTIVE"

    pol_a, name_a = _policy(ctx, control, engine_id, gw_a_arn)
    pol_b, name_b = _policy(ctx, control, engine_id, gw_b_arn)
    both = {pol_a: (name_a, "ACTIVE", "ACTIVE"), pol_b: (name_b, "ACTIVE", "ACTIVE")}

    arn_form = re.compile(
        rf"arn:aws[-a-z]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:"
        rf"policy-engine/{re.escape(engine_id)}/policy/(?P<pid>[A-Za-z0-9_-]+)"
    )
    paged_sizes: list[int] = []

    def paged_ids() -> dict:
        items, token = [], None
        paged_sizes.clear()
        while True:
            kwargs = {"maxResults": 1}
            if token:
                kwargs["nextToken"] = token
            page = control.list_policy_summaries(policyEngineId=engine_id, **kwargs)
            paged_sizes.append(len(page["policies"]))
            items.extend(page["policies"])
            token = page.get("nextToken")
            if not token:
                break
        for item in items:
            leaked = sorted({"definition", "description", "statusReasons"} & set(item))
            assert not leaked, f"summary {item['policyId']!r} carries {leaked!r}"
            match = arn_form.fullmatch(item["policyArn"])
            assert match and match["pid"] == item["policyId"], (
                f"summary ARN {item['policyArn']!r} does not name policy {item['policyId']!r} "
                f"in engine {engine_id!r}"
            )
            assert item["policyEngineId"] == engine_id, (
                f"summary names engine {item['policyEngineId']!r}, expected {engine_id!r}"
            )
        return {
            i["policyId"]: (i["name"], i["status"], i.get("enforcementMode")) for i in items
        }

    every = _wait_for(paged_ids, lambda seen: seen == both,
                      until=_deadline(ctx, 60), what="paged summaries")
    assert every == both, f"paged summaries (name, status, enforcementMode) {every!r}"
    assert max(paged_sizes) == 1, f"maxResults=1 pages held {paged_sizes!r} summaries"

    def scoped(arn: str) -> set:
        return {i["policyId"] for i in _summaries(control, engine_id, targetResourceScope=arn)}

    only_a = _wait_for(lambda: scoped(gw_a_arn), lambda ids: ids == {pol_a},
                       until=_deadline(ctx, 60), what="summaries scoped to gateway A")
    only_b = _wait_for(lambda: scoped(gw_b_arn), lambda ids: ids == {pol_b},
                       until=_deadline(ctx, 60), what="summaries scoped to gateway B")
    assert only_a == {pol_a} and only_b == {pol_b}, f"scoped A {only_a!r}, scoped B {only_b!r}"

    control.delete_policy(policyEngineId=engine_id, policyId=pol_a)
    _gone(lambda: control.get_policy(policyEngineId=engine_id, policyId=pol_a),
          "ResourceNotFoundException", until=_deadline(ctx, 120), what=f"policy {pol_a}")

    only_b_left = {pol_b: both[pol_b]}
    left = _wait_for(paged_ids, lambda seen: seen == only_b_left,
                     until=_deadline(ctx, 60), what="paged summaries after the delete")
    assert left == only_b_left, f"after deleting policy A the engine lists {left!r}"
    emptied = _wait_for(lambda: scoped(gw_a_arn), lambda ids: ids == set(),
                        until=_deadline(ctx, 60), what="gateway A scope after the delete")
    assert emptied == set(), f"gateway A scope still lists {emptied!r}"
    still_b = scoped(gw_b_arn)
    assert still_b == {pol_b}, f"gateway B scope lists {still_b!r} after deleting A's policy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
