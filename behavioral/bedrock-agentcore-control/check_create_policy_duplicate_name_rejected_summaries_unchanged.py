"""create-policy-duplicate-name-rejected-summaries-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-duplicate-name-rejected-summaries-unchanged"
GROUP = "validation"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _settle_and_delete(read_status, delete, *, until: float, what: str) -> None:
    """Wait out a settling status, delete once, then wait until the read is not found."""
    try:
        _wait_for(read_status, lambda s: s not in _SETTLING, until=until, what=what)
        delete()
        while True:
            state = read_status()
            if time.monotonic() > until:
                raise AssertionError(f"{what} still readable after its delete: {state!r}")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _word(ctx, prefix: str) -> str:
    """A unique name of letters, digits and underscores, as policy and engine names require."""
    return ctx.unique_name(prefix).replace("-", "_")[:48]


def _assert_form(value: str, pattern: str, what: str) -> None:
    """Fail unless ``value`` fully matches the documented ``pattern`` of ``what``."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} does not have the documented form"


def _summary_names(control, engine_id: str) -> dict:
    """policyId -> name for every summary in ``engine_id``, across all pages."""
    found, token = {}, None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = control.list_policy_summaries(policyEngineId=engine_id, **kwargs)
        found.update({p["policyId"]: p["name"] for p in page["policies"]})
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicy reusing a policy name the engine holds is refused with ConflictException, the
    engine's summaries and the first policy's statement stay as they were, and a new name succeeds.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-dupname-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    gateway_name = ctx.unique_name("sim2real-dupname-gw-")
    gateway = None
    for attempt in range(6):
        try:
            gateway = control.create_gateway(
                name=gateway_name, roleArn=role_arn,
                authorizerType="AWS_IAM", tags={"sim2real": CHECK},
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
    gateway_id, gateway_arn = gateway["gatewayId"], gateway["gatewayArn"]
    ctx.on_cleanup(lambda: _settle_and_delete(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        until=time.monotonic() + 240, what=f"gateway {gateway_id}",
    ))
    _assert_form(gateway_id, rf"{re.escape(gateway_name)}-[0-9a-z]{{10}}", "gatewayId")
    _assert_form(
        gateway_arn,
        rf"arn:aws(|-cn|-us-gov):bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:"
        rf"gateway/{re.escape(gateway_id)}",
        "gatewayArn",
    )
    gw_state = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"), until=_deadline(ctx, 240), what="gateway status",
    )
    assert gw_state == "READY", f"gateway ended {gw_state!r}, expected READY"

    engine_name = _word(ctx, "sim2realdupe")
    engine_id = control.create_policy_engine(
        name=engine_name, tags={"sim2real": CHECK},
    )["policyEngineId"]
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

    def create(name: str, statement: str) -> str:
        policy_id = control.create_policy(
            policyEngineId=engine_id, name=name,
            definition={"cedar": {"statement": statement}},
            validationMode="IGNORE_ALL_FINDINGS",
        )["policyId"]
        ctx.on_cleanup(lambda pid=policy_id: _settle_and_delete(
            lambda: control.get_policy(policyEngineId=engine_id, policyId=pid)["status"],
            lambda: control.delete_policy(policyEngineId=engine_id, policyId=pid),
            until=time.monotonic() + 120, what=f"policy {pid}",
        ))
        _assert_form(policy_id, rf"{re.escape(name)}-[a-z0-9_]{{10}}", "policyId")
        final = _wait_for(
            lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id)["status"],
            lambda s: s in ("ACTIVE", "CREATE_FAILED"), until=_deadline(ctx, 120),
            what="policy status",
        )
        assert final == "ACTIVE", f"policy {name!r} ended {final!r}, expected ACTIVE"
        return policy_id

    permit = f'permit(principal, action, resource == AgentCore::Gateway::"{gateway_arn}");'
    forbid = f'forbid(principal, action, resource == AgentCore::Gateway::"{gateway_arn}");'
    taken = _word(ctx, "sim2realdupp")
    first = create(taken, permit)

    def duplicate():
        made = control.create_policy(
            policyEngineId=engine_id, name=taken,
            definition={"cedar": {"statement": forbid}},
            validationMode="IGNORE_ALL_FINDINGS",
        )
        ctx.on_cleanup(lambda pid=made["policyId"]: _settle_and_delete(
            lambda: control.get_policy(policyEngineId=engine_id, policyId=pid)["status"],
            lambda: control.delete_policy(policyEngineId=engine_id, policyId=pid),
            until=time.monotonic() + 120, what=f"policy {pid}",
        ))
        return made

    code, message = _refusal(duplicate)
    assert (code, message) == ("ConflictException", "Policy with the same name already exists"), (
        f"duplicate name refused with {(code, message)!r}"
    )

    listed = _summary_names(control, engine_id)
    assert listed == {first: taken}, f"after the refused create the engine lists {listed!r}"
    kept = control.get_policy(policyEngineId=engine_id, policyId=first)["definition"]
    assert kept == {"cedar": {"statement": permit}}, f"first policy now reads {kept!r}"

    fresh = _word(ctx, "sim2realdupq")
    second = create(fresh, forbid)
    both = _wait_for(lambda: _summary_names(control, engine_id),
                     lambda m: m == {first: taken, second: fresh},
                     until=_deadline(ctx, 60), what="summaries after the new name")
    assert both == {first: taken, second: fresh}, f"engine lists {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
