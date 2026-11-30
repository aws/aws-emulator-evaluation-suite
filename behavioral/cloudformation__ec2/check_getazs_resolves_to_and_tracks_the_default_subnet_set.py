"""getazs-resolves-to-and-tracks-the-default-subnet-set."""
# Fn::GetAZs resolves to the AZs in which the ACCOUNT holds a default subnet, not the region's AZs.
# The check changes that set by one zone and asserts GetAZs follows: additive when some AZ lacks a
# default subnet (it deletes only its own subnet), else subtractive.
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "getazs-resolves-to-and-tracks-the-default-subnet-set"
GROUP = "intrinsic_functions"
SERVICES = ["cloudformation", "ec2"]

STACK_TIMEOUT_S = 300.0
SUBNET_SETTLE_S = 180.0
_CREATE_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_ALREADY_GONE = {"InvalidSubnetID.NotFound", "InvalidSubnetId.NotFound"}
_OUTPUT_KEYS = {"FromEmpty", "FromRegion", "FirstSelected"}


# sweep:never — deletes or creates a default subnet of the account baseline: Fn::GetAZs follows the
# account's default subnets, so the claim must change that set, and a recreated default subnet gets a
# new subnet id, so no restore is exact.
@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:ec2-default-subnets",
    "sweep:never",
)
def run(ctx) -> None:
    """Fn::GetAZs resolves to exactly the AZs where this account has a default subnet (per ec2
    DescribeSubnets) and tracks that set: a one-zone change shows up, and undoing it restores it.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")

    region_azs = _regular_azs(ec2)
    baseline_pairs = _default_subnet_pairs(ec2)
    baseline_azs = sorted(baseline_pairs)

    # --- Beat 0: choose the direction this account has room for -----------------------------------
    plan = _plan_mutation(ec2, region_azs=region_azs, baseline_azs=baseline_azs)
    assert plan is not None, (
        f"required prerequisite absent: cannot change the default-subnet set in this account. Region "
        f"AZs {region_azs!r}; AZs with a default subnet {baseline_azs!r}. An additive run needs an AZ "
        f"without one; a subtractive run needs at least two default subnets of which one has no ENIs. "
        f"One of those held in every account observed"
    )
    expected_after = sorted(plan["expected_after"])
    assert expected_after != baseline_azs, (
        f"the planned mutation must CHANGE the default-subnet AZ set, or the tracking beat asserts "
        f"nothing: baseline {baseline_azs!r} vs planned {expected_after!r}"
    )

    # --- Beat 1: the static cross-check, plus the shape of what GetAZs returns ---------------------
    before_outputs = _evaluate(ctx, cf, "baseline")
    before = _azs_of(before_outputs)
    assert before == baseline_azs, (
        f"Fn::GetAZs must return exactly the AZs where this account has a DEFAULT SUBNET. ec2 "
        f"DescribeSubnets(defaultForAz=true) says {baseline_azs!r}; the template resolved {before!r}. "
        f"For reference the region has {region_azs!r} -- a target returning the region's AZ list "
        f"instead of the account's default-subnet AZs fails here"
    )
    # Catches an invented or cross-region zone name that happens to have the right cardinality.
    assert set(before) <= set(region_azs), (
        f"Fn::GetAZs returned {sorted(set(before) - set(region_azs))!r}, which are not availability "
        f"zones of {ctx.region!r} ({region_azs!r})"
    )
    assert before_outputs["FromRegion"] == before_outputs["FromEmpty"], (
        f"Fn::GetAZs '' and Fn::GetAZs {ctx.region!r} must be identical, got "
        f"{before_outputs['FromEmpty']!r} vs {before_outputs['FromRegion']!r}"
    )
    assert before_outputs["FirstSelected"] == _ordered_azs(before_outputs)[0], (
        f"Fn::Select[0] over Fn::GetAZs must be its first element "
        f"{_ordered_azs(before_outputs)[0]!r}, got {before_outputs['FirstSelected']!r} -- a target "
        f"returning a joined STRING rather than a list resolves Select differently"
    )

    # --- Beat 2: change the default-subnet set ------------------------------------------------------
    plan["apply"]()
    # Registered IMMEDIATELY, before any assertion that could abandon a half-mutated account. Beat 4
    # normally performs the undo in band and this becomes a no-op.
    ctx.on_cleanup(plan["undo"])
    _await_default_subnet_azs(ec2, expected=expected_after, why=f"after {plan['direction']} mutation")

    # --- Beat 3: GetAZs must have FOLLOWED, by exactly one zone, and its LENGTH with it ------------
    # The discriminating beat, and it fires in every account whatever its starting shape. A target whose
    # Fn::GetAZs is a static region list, or derives from anything other than its own default-subnet
    # state, returns `before` again here.
    mutated = _azs_of(_evaluate(ctx, cf, f"after {plan['direction']}"))
    assert mutated == expected_after, (
        f"a {plan['direction']} change to the default subnet in {plan['az']!r} must move Fn::GetAZs: "
        f"expected {expected_after!r}, got {mutated!r} (it was {before!r})"
    )
    # Selecting one past the new end must fail. Guards against a target that edits the joined string
    # without changing the length of the list it resolves to.
    _assert_select_out_of_range(ctx, cf, len(expected_after))

    # --- Beat 4: undo IN BAND, and assert GetAZs comes back exactly --------------------------------
    # Done here rather than left to teardown on purpose: the reverse direction is half the claim, and a
    # restore that happens only in cleanup is never asserted. Asserting the (AZ, CIDR) PAIRS rather than
    # the AZ names makes this an exact-restoration claim -- measured, create_default_subnet reinstates
    # the same CIDR.
    plan["undo"]()
    _await_default_subnet_azs(ec2, expected=baseline_azs, why="after undo")
    assert _default_subnet_pairs(ec2) == baseline_pairs, (
        f"undoing the mutation must restore the default subnets EXACTLY, CIDRs included: expected "
        f"{baseline_pairs!r}, got {_default_subnet_pairs(ec2)!r}"
    )
    restored = _azs_of(_evaluate(ctx, cf, "after undo"))
    assert restored == baseline_azs, (
        f"undoing the change must return Fn::GetAZs to {baseline_azs!r}, got {restored!r}. Tracking "
        f"must work in BOTH directions -- a target that caches the mutated list passes Beat 3 and "
        f"fails here"
    )


def _regular_azs(ec2) -> list[str]:
    """The region's ordinary available AZs, excluding local and wavelength zones.

    Filtered on ZoneType, not OptInStatus: ordinary AZs in an opt-in region report "opted-in".
    """
    return sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones()["AvailabilityZones"]
        if z.get("ZoneType") == "availability-zone" and z.get("State") == "available"
    )


def _plan_mutation(ec2, *, region_azs: list[str], baseline_azs: list[str]) -> dict | None:
    """Pick the one-zone change this account has room for, ADDITIVE first (it deletes only its own).

    Subtractive skips any subnet holding an ENI, so the delete cannot fail on DependencyViolation.
    """
    gaps = [az for az in region_azs if az not in baseline_azs]
    if gaps:
        az = gaps[0]
        created: dict = {}

        def apply_additive() -> None:
            subnet = ec2.create_default_subnet(AvailabilityZone=az)["Subnet"]
            assert subnet.get("DefaultForAz") is True, (
                f"create_default_subnet must produce a DEFAULT subnet, got {subnet!r}"
            )
            assert subnet["AvailabilityZone"] == az, (
                f"the new default subnet must be in {az!r}, got {subnet['AvailabilityZone']!r}"
            )
            created["id"] = subnet["SubnetId"]

        def undo_additive() -> None:
            if created.get("id"):
                _delete_subnet_if_present(ec2, created["id"])

        return {"direction": "additive", "az": az,
                "expected_after": baseline_azs + [az],
                "apply": apply_additive, "undo": undo_additive}

    # Pristine: every zone already has a default subnet, so the only way to change the set is to remove
    # one. Prefer the last zone alphabetically -- the least likely to be what other tooling reaches for.
    empty = sorted(
        (sn for sn in _default_subnets(ec2) if _eni_count(ec2, sn["SubnetId"]) == 0),
        key=lambda sn: sn["AvailabilityZone"],
    )
    if len(baseline_azs) < 2 or not empty:
        return None
    victim = empty[-1]
    az = victim["AvailabilityZone"]

    def apply_subtractive() -> None:
        ec2.delete_subnet(SubnetId=victim["SubnetId"])

    def undo_subtractive() -> None:
        _create_default_subnet_if_absent(ec2, az)

    return {"direction": "subtractive", "az": az,
            "expected_after": [x for x in baseline_azs if x != az],
            "apply": apply_subtractive, "undo": undo_subtractive}


def _default_subnets(ec2) -> list[dict]:
    return [
        sn
        for page in ec2.get_paginator("describe_subnets").paginate(
            Filters=[{"Name": "defaultForAz", "Values": ["true"]}]
        )
        for sn in page["Subnets"]
    ]


def _default_subnet_pairs(ec2) -> dict[str, str]:
    """AZ -> CidrBlock for every default subnet. The arbiter for what Fn::GetAZs must return, and (with
    the CIDR) for whether an undo restored the account exactly."""
    return {sn["AvailabilityZone"]: sn["CidrBlock"] for sn in _default_subnets(ec2)}


def _eni_count(ec2, subnet_id: str) -> int:
    """An ENI in the subnet makes delete_subnet fail DependencyViolation, so a subnet holding one is
    never chosen as the subtractive victim."""
    return sum(
        1
        for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )
        for _ in page["NetworkInterfaces"]
    )


def _delete_subnet_if_present(ec2, subnet_id: str) -> None:
    """Idempotent: Beat 4 normally deletes in band, so the teardown call finds it already gone."""
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in _ALREADY_GONE:
            raise


def _create_default_subnet_if_absent(ec2, az: str) -> None:
    """Idempotent restore. Beat 4 normally runs it in band, so the teardown call finds the zone already
    served and returns early rather than provoking a duplicate-subnet error."""
    if az in _default_subnet_pairs(ec2):
        return
    try:
        ec2.create_default_subnet(AvailabilityZone=az)
    except ClientError as exc:
        if az not in _default_subnet_pairs(ec2):
            raise AssertionError(
                f"failed to restore the default subnet in {az!r}, so this account is left with fewer "
                f"default subnets than it started with: {exc.response.get('Error', {})!r}"
            ) from exc


def _await_default_subnet_azs(ec2, *, expected: list[str], why: str) -> None:
    """Subnet create/delete reaches DescribeSubnets quickly but not instantly, and a template evaluated
    too early reads the OLD set and fails for the wrong reason. Bounded; RAISES on timeout."""
    deadline = time.monotonic() + SUBNET_SETTLE_S
    last = None
    while time.monotonic() < deadline:
        last = sorted(_default_subnet_pairs(ec2))
        if last == expected:
            return
        time.sleep(3.0)
    raise AssertionError(
        f"EC2 never reported default-subnet AZs {expected!r} [{why}] within {SUBNET_SETTLE_S}s "
        f"(last={last!r})"
    )


def _azs_template() -> str:
    """Fn::GetAZs both ways plus a Select, so one stack settles the value, the empty-string contract and
    the list-ness of the result."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
            "Outputs": {
                "FromEmpty": {"Value": {"Fn::Join": [",", {"Fn::GetAZs": ""}]}},
                "FromRegion": {"Value": {"Fn::Join": [",", {"Fn::GetAZs": {"Ref": "AWS::Region"}}]}},
                "FirstSelected": {"Value": {"Fn::Select": ["0", {"Fn::GetAZs": ""}]}},
            },
        }
    )


def _select_template(index: int) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
            "Outputs": {
                "OutOfRange": {"Value": {"Fn::Select": [str(index), {"Fn::GetAZs": ""}]}}
            },
        }
    )


def _ordered_azs(outputs: dict[str, str]) -> list[str]:
    """GetAZs in the order CloudFormation returned them -- needed for the Fn::Select[0] assertion."""
    return [az for az in outputs["FromEmpty"].split(",") if az]


def _azs_of(outputs: dict[str, str]) -> list[str]:
    return sorted(_ordered_azs(outputs))


def _evaluate(ctx, cf, label: str) -> dict[str, str]:
    """Deploy a throwaway stack and return its resolved Outputs.

    One stack per evaluation: Fn::GetAZs resolves at template-processing time, not on re-read.
    """
    stack = ctx.unique_name("sim2real-cfn-getazs-")
    cf.create_stack(StackName=stack, TemplateBody=_azs_template())
    ctx.on_cleanup(lambda: _delete_stack_if_present(cf, stack))
    described = _poll_stack(cf, stack)
    assert described["StackStatus"] == "CREATE_COMPLETE", (
        f"[{label}] stack {stack!r} must reach CREATE_COMPLETE, got {described['StackStatus']!r} "
        f"({described.get('StackStatusReason')!r})"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in described.get("Outputs") or []}
    assert set(outputs) == _OUTPUT_KEYS, (
        f"[{label}] every declared output must resolve; got {sorted(outputs)!r}"
    )
    return outputs


def _assert_select_out_of_range(ctx, cf, index: int) -> None:
    """Selecting `index` from a list that is `index` long must fail the stack, naming the index."""
    stack = ctx.unique_name("sim2real-cfn-getazs-oob-")
    created = cf.create_stack(StackName=stack, TemplateBody=_select_template(index))
    # A rolled-back stack still EXISTS in ROLLBACK_COMPLETE, so it needs teardown -- registered before
    # the first assertion that could abandon it.
    ctx.on_cleanup(lambda: _delete_stack_if_present(cf, stack))
    assert created.get("StackId"), (
        f"an out-of-range Fn::Select is not refused synchronously (measured); CreateStack must return a "
        f"StackId, got {created!r}"
    )
    described = _poll_stack(cf, stack)
    assert described["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"selecting index {index} of a {index}-element Fn::GetAZs must roll the stack back, got "
        f"{described['StackStatus']!r} -- a target resolving it has a longer list than EC2 justifies"
    )
    # The reason appears on the ROLLBACK_IN_PROGRESS event, not on a CREATE_FAILED event nor in the
    # final StackStatusReason, so every event's reason is collected.
    joined = " | ".join(
        event["ResourceStatusReason"]
        for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack)
        for event in page["StackEvents"]
        if event.get("ResourceStatusReason")
    )
    assert f"cannot select nonexistent value at index {index}" in joined, (
        f"the rollback must name Fn::Select and the out-of-range index {index}; got {joined!r}. Any "
        f"other cause -- a throttle, a quota, a permission -- also reaches ROLLBACK_COMPLETE"
    )
    assert not (described.get("Outputs") or []), (
        f"a stack that failed to resolve an Output must publish none, got {described.get('Outputs')!r}"
    )


def _poll_stack(cf, stack_name: str) -> dict:
    deadline = time.monotonic() + STACK_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        last = cf.describe_stacks(StackName=stack_name)["Stacks"][0]
        if last["StackStatus"] in _CREATE_TERMINAL:
            return last
        time.sleep(4.0)
    last_status = last.get("StackStatus") if last else None
    raise AssertionError(
        f"stack {stack_name!r} did not reach a create-terminal state within {STACK_TIMEOUT_S}s "
        f"(last={last_status!r})"
    )


def _delete_stack_if_present(cf, stack_name: str) -> None:
    try:
        cf.delete_stack(StackName=stack_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("StackNotFoundException", "ValidationError") or (
            exc.response["Error"]["Code"] == "ValidationError"
            and "does not exist" not in exc.response["Error"]["Message"]
        ):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
