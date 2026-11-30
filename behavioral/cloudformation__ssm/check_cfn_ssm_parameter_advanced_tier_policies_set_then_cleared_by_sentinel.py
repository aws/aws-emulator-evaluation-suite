"""cfn-ssm-parameter-advanced-tier-policies-set-then-cleared-by-sentinel."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "cfn-ssm-parameter-advanced-tier-policies-set-then-cleared-by-sentinel"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

_STACK_S = 600.0
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_CREATE_ENDED = frozenset({"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"})
_UPDATE_ENDED = frozenset({
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
})


def _iso_instant(when: datetime) -> str:
    """ISO_INSTANT, the format the Expiration policy documents by example."""
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_instant(s: str) -> datetime:
    """Parse the round-tripped Timestamp attribute, with or without fractional seconds."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise AssertionError(f"unparseable ISO_INSTANT Timestamp: {s!r}")


def _template(name: str, value: str, policies: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {
                "Type": "AWS::SSM::Parameter",
                "Properties": {
                    "Name": name,
                    "Type": "String",
                    "Value": value,
                    "Tier": "Advanced",
                    "Policies": policies,
                },
            },
        },
    })


def _stack(cfn, stack_id: str) -> dict:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]


def _settle(cfn, stack_id: str, ended: frozenset, *, cap_s: float = _STACK_S) -> dict:
    """Poll DescribeStacks by StackId until the status is one that ends this operation.

    Waiting for the operation's own end states keeps a read that still shows the previous
    operation's terminal status from settling the poll early.
    """
    deadline = time.monotonic() + cap_s
    while True:
        stack = _stack(cfn, stack_id)
        if stack["StackStatus"] in ended:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"{stack_id} still {stack['StackStatus']!r} after {cap_s:.0f}s")
        time.sleep(3.0)


def _delete_stack(cfn, stack_id: str) -> None:
    """DeleteStack by id and poll to DELETE_COMPLETE; DELETE_FAILED or a timeout raises."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _STACK_S
    while True:
        stack = _stack(cfn, stack_id)
        if stack["StackStatus"] == "DELETE_COMPLETE":
            return
        if stack["StackStatus"] == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(
                f"stack {stack_id} delete ended {stack['StackStatus']!r}: "
                f"{stack.get('StackStatusReason')!r}"
            )
        time.sleep(3.0)


def _metadata(ssm, name: str) -> dict:
    """The single ParameterMetadata DescribeParameters reports for an exact name."""
    found = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )["Parameters"]
    assert len(found) == 1, f"DescribeParameters for {name!r} returned {found!r}"
    return found[0]


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CFN-declared AWS::SSM::Parameter with Tier Advanced applies an Expiration policy that
    DescribeParameters reports, and a Policies="[{}]" update clears it while the Tier and Value
    stay in place.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")

    name = ctx.unique_name("sim2real-behav-ssmpolicy-")
    stack_name = ctx.unique_name("sim2real-behav-ssmpolicy-")

    # 30 days out: expiry is enforced by an asynchronous periodic scan and must not fire mid-check.
    expiry = _iso_instant(datetime.now(timezone.utc) + timedelta(days=30))
    expiration = json.dumps([{"Type": "Expiration", "Version": "1.0", "Attributes": {"Timestamp": expiry}}])

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(name, "v1", expiration), Tags=_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    created = _settle(cfn, stack_id, _CREATE_ENDED)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )

    meta = _metadata(ssm, name)
    assert meta["Tier"] == "Advanced", f"the templated Tier must take effect, got {meta['Tier']!r}"
    policies = meta.get("Policies", [])
    assert [p["PolicyType"] for p in policies] == ["Expiration"], (
        f"expected exactly one Expiration policy, got {policies!r}"
    )
    stored = json.loads(policies[0]["PolicyText"])
    assert _parse_instant(stored["Attributes"]["Timestamp"]) == _parse_instant(expiry), (
        f"the Expiration policy must round-trip the exact instant from the template; "
        f"expected {expiry!r}, got {stored['Attributes'].get('Timestamp')!r}"
    )
    version_before = meta["Version"]

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "v1", "[{}]"))
    updated = _settle(cfn, stack_id, _UPDATE_ENDED)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"clearing Policies via the sentinel must update in place, got {updated['StackStatus']!r}: "
        f"{updated.get('StackStatusReason')!r}"
    )

    after = _metadata(ssm, name)
    assert after.get("Policies", []) == [], (
        f'Policies="[{{}}]" must remove every policy, still carries {after.get("Policies")!r}'
    )
    assert after["Tier"] == "Advanced", (
        f"clearing Policies must not revert the Tier, got {after['Tier']!r}"
    )
    assert after["Version"] == version_before + 1, (
        f"an in-place update must advance the existing parameter's version counter by exactly "
        f"one; expected {version_before + 1}, got {after['Version']}"
    )

    _delete_stack(cfn, stack_id)
    remaining = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )["Parameters"]
    assert remaining == [], f"DeleteStack must remove the parameter, still found {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
