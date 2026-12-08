"""policy-summary-read-through-other-engine-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-summary-read-through-other-engine-rejected"
GROUP = "policy-summary"
SERVICES = ["bedrock-agentcore-control"]

_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$")
_STATEMENT = "permit(principal, action, resource is AgentCore::Gateway);"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


def _settle(ctx, read, busy: tuple, what: str):
    """Poll ``read()`` until its status leaves ``busy``, within the check's remaining time."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 90)
    while True:
        result = read()
        if result["status"] not in busy:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {result['status']!r}")
        time.sleep(2)


def _gone(ctx, read, what: str) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 10))
    while True:
        try:
            state = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after delete: {state.get('status')!r}")
        time.sleep(2)


def _engine(ctx, bac) -> str:
    """A new ACTIVE policy engine, deleted (and waited gone) at the end."""
    name = ctx.unique_name("sim2real_pse_").replace("-", "_")
    eid = bac.create_policy_engine(name=name, clientToken=str(uuid.uuid4()))["policyEngineId"]
    assert _ID.match(eid), f"policyEngineId ({len(eid)} chars) does not match the id pattern"
    ctx.on_cleanup(lambda: _gone(ctx, lambda: bac.get_policy_engine(policyEngineId=eid), "engine"))
    ctx.on_cleanup(
        _teardown(lambda: bac.delete_policy_engine(policyEngineId=eid), "ResourceNotFoundException")
    )
    state = _settle(ctx, lambda: bac.get_policy_engine(policyEngineId=eid), ("CREATING",), "engine")
    assert state["status"] == "ACTIVE", f"policy engine settled at {state['status']!r}"
    return eid


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy summary is served only through the engine that holds the policy: the same policy id
    read through another engine of the account is not found, while its own engine returns it.
    """
    bac = ctx.client("bedrock-agentcore-control")
    owner = _engine(ctx, bac)
    other = _engine(ctx, bac)

    policy_name = ctx.unique_name("sim2real_psp_").replace("-", "_")
    created = bac.create_policy(
        policyEngineId=owner,
        name=policy_name,
        definition={"cedar": {"statement": _STATEMENT}},
        validationMode="IGNORE_ALL_FINDINGS",
        clientToken=str(uuid.uuid4()),
    )
    policy_id = created["policyId"]
    assert _ID.match(policy_id), f"policyId ({len(policy_id)} chars) does not match the id pattern"
    ctx.on_cleanup(
        lambda: _gone(
            ctx,
            lambda: bac.get_policy(policyEngineId=owner, policyId=policy_id),
            "policy",
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: bac.delete_policy(policyEngineId=owner, policyId=policy_id),
            "ResourceNotFoundException",
        )
    )

    summary = _settle(
        ctx,
        lambda: bac.get_policy_summary(policyEngineId=owner, policyId=policy_id),
        ("CREATING",),
        "policy",
    )
    assert summary["status"] == "ACTIVE", f"policy settled at {summary['status']!r}"
    assert summary["policyEngineId"] == owner, "the summary names a different engine"
    assert summary["name"] == policy_name, f"the summary name is {summary['name']!r}"
    assert summary["policyArn"] == created["policyArn"], "the summary ARN differs from create's"
    assert summary["enforcementMode"] == "ACTIVE", (
        f"default enforcementMode is {summary['enforcementMode']!r}"
    )

    code, message = _refusal(lambda: bac.get_policy_summary(policyEngineId=other, policyId=policy_id))
    assert code == "ResourceNotFoundException", f"read through the other engine gave {code!r}"
    assert message.startswith("Policy with ID ") and message.endswith(" not found"), (
        f"refusal message does not follow the not-found template ({len(message)} chars)"
    )
    assert policy_id in message, "the refusal message does not name the requested policy id"

    own = bac.list_policy_summaries(policyEngineId=owner)
    assert [p["policyId"] for p in own["policies"]] == [policy_id], (
        f"the owning engine lists {len(own['policies'])} summaries, not just its one policy"
    )
    listed = bac.list_policy_summaries(policyEngineId=other)
    assert all(p["policyId"] != policy_id for p in listed["policies"]), (
        "the other engine lists the policy among its summaries"
    )

    again = bac.get_policy_summary(policyEngineId=owner, policyId=policy_id)
    assert (again["policyId"], again["status"]) == (policy_id, "ACTIVE"), (
        f"after the refused read the owning engine returned {again['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
