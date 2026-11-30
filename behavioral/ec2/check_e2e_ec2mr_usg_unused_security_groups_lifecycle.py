"""e2e-ec2mr-usg-unused-security-groups-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-ec2mr-usg-unused-security-groups-lifecycle"

GROUP = "deploy-e2e-lifecycle"

SERVICES = ["ec2"]

PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

# Stack create and delete are each polled to a terminal state within this bound.
_STACK_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "usg-group-usage-estate" / "template.json"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a security-group estate, count ENI-unattached groups twice (must match), find unused
    groups and which are referenced by another group's rule, remove the out-of-band referrer, and
    destroy the stack.
    """
    trajectory = _UsgTrajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for key in ("VpcId", "DefaultGroupId", "AttachedGroupId", "ReferencedGroupId",
                    "ReferrerGroupId", "OrphanGroupId", "InterfaceId"):
            assert est["outputs"].get(key), (
                f"the stack produced no {key} output: {est['outputs']!r}"
            )
        vpc = est["outputs"]["VpcId"]
        ec2 = ctx.client("ec2")
        groups = {
            g["GroupId"] for g in ec2.describe_security_groups(
                Filters=[{"Name": "vpc-id", "Values": [vpc]}]
            )["SecurityGroups"]
        }
        expected_groups = {est["outputs"][k] for k in (
            "DefaultGroupId", "AttachedGroupId", "ReferencedGroupId", "ReferrerGroupId",
            "OrphanGroupId")}
        # The deploy phase also creates one group outside the stack whose rule references a
        # group inside it.
        assert groups == expected_groups | {est["external_group"]}, (
            f"the deployed VPC holds groups {sorted(groups)!r}, expected the five the estate "
            f"declares {sorted(expected_groups)!r} plus the out-of-band referrer "
            f"{est['external_group']!r}"
        )

    with j.phase("pre_invoke"):
        # A read-only count over a static estate must return the same result twice.
        first = _unused_by_eni(ctx, est["region"])
        second = _unused_by_eni(ctx, est["region"])
        assert second == first, (
            f"the pre_invoke count is not idempotent over a static estate: {second!r} != {first!r}"
        )
        ours = first["unattached_in_vpc"]
        # Every group in the estate VPC except the one the ENI names.
        want = {est["outputs"][k] for k in
                ("DefaultGroupId", "ReferencedGroupId", "ReferrerGroupId", "OrphanGroupId")}
        want |= {est["external_group"]}
        assert ours == want, (
            f"the hook's predicate calls {sorted(ours)!r} unattached inside {est['outputs']['VpcId']!r}, "
            f"expected {sorted(want)!r} — the ENI-attached group "
            f"{est['outputs']['AttachedGroupId']!r} must be the only one excluded"
        )
        assert est["outputs"]["AttachedGroupId"] not in ours, (
            f"the ENI-attached group {est['outputs']['AttachedGroupId']!r} is counted as unattached "
            f"despite interface {est['outputs']['InterfaceId']!r} naming it"
        )
        assert ctx.region in first["regions"], (
            f"the hook enumerated the enabled regions {sorted(first['regions'])!r}, which lack the "
            f"region the estate lives in, {ctx.region!r}, so its loop cannot answer 'all regions'"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_KEYS), (
            f"the derivation produced keys {sorted(answer)!r}, expected "
            f"{sorted(trajectory.ANSWER_KEYS)!r}"
        )
        # The derivation reads the estate VPC's groups only, so its answer is exactly the
        # estate's ENI-unattached groups: every group but the one the interface names.
        unattached = sorted({est["outputs"][k] for k in (
            "DefaultGroupId", "ReferencedGroupId", "ReferrerGroupId", "OrphanGroupId")}
            | {est["external_group"]})
        assert answer["unused"] == unattached, (
            f"the derived unused groups are {answer['unused']!r}, expected the estate's "
            f"ENI-unattached groups {unattached!r}"
        )
        assert answer["total"] == len(unattached), (
            f"the derived unused total is {answer['total']!r}, expected {len(unattached)} for the "
            f"groups {unattached!r}"
        )
        assert answer["defaults"] == 1, (
            f"the derived default-group count is {answer['defaults']!r}; the estate VPC has "
            f"exactly one default group, {est['outputs']['DefaultGroupId']!r}, and nothing "
            f"attaches it"
        )
        assert answer["example_non_default"] is not None, (
            "the derivation named no non-default unused group, but the estate deploys three"
        )
        candidates = {est["outputs"]["ReferencedGroupId"], est["outputs"]["ReferrerGroupId"],
                      est["outputs"]["OrphanGroupId"], est["external_group"]}
        assert answer["example_non_default"] in candidates, (
            f"the named example unused group is {answer['example_non_default']!r}, which is none of "
            f"the estate's non-default unattached groups {sorted(candidates)!r}"
        )
        # The referenced group is unattached to any ENI yet still in use.
        assert answer["referenced_is_unattached"] is True, (
            f"the referenced group {est['outputs']['ReferencedGroupId']!r} reports as ENI-attached, "
            f"so this estate no longer expresses the misclassification"
        )
        want_referrers = sorted({est["outputs"]["ReferrerGroupId"], est["external_group"]})
        assert answer["referrers_of_referenced"] == want_referrers, (
            f"ip-permission.group-id={est['outputs']['ReferencedGroupId']!r} matched "
            f"{answer['referrers_of_referenced']!r}, expected {want_referrers!r} — the group the "
            f"stack declares as referrer AND the out-of-band one, both references the ENI view "
            f"cannot see"
        )
        assert answer["orphan_referrers"] == [], (
            f"the genuinely-unused orphan group is reported as referenced by "
            f"{answer['orphan_referrers']!r}; it must be referenced by nothing, otherwise the "
            f"reference filter is matching indiscriminately"
        )

    with j.phase("cleanup"):
        # CloudFormation does not know about the out-of-band rule referencing a stack group;
        # DeleteSecurityGroup on a referenced group fails with DependencyViolation, so the stack
        # delete fails unless that rule is removed first.
        removed = est["drop_out_of_band"]()
        assert removed == 0, (
            f"cleanup left {removed} out-of-band dependency(ies) on the stack's groups; the stack "
            f"delete in phase 5 cannot succeed while any remain"
        )
        ec2 = ctx.client("ec2")
        lingering = [
            g["GroupId"] for g in ec2.describe_security_groups(
                Filters=[{"Name": "ip-permission.group-id",
                          "Values": [est["outputs"]["ReferencedGroupId"]]}]
            )["SecurityGroups"]
            if g["GroupId"] != est["outputs"]["ReferrerGroupId"]
        ]
        assert lingering == [], (
            f"after cleanup, groups {lingering!r} outside the stack still reference "
            f"{est['outputs']['ReferencedGroupId']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted through CloudFormation: deleted EC2 resources can keep listing for a while, so
        # absence through ec2 is not promptly assertable.
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"expected {want!r}, got {err!r} — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, est: dict) -> tuple[dict, tuple[str, ...]]:
    """Derive unused groups by ENI attachment, plus which groups are referenced by a rule.

    Returns the answer dict and the operations fired, for comparison with the expected sequence.
    """
    ec2 = ctx.client("ec2")
    fired: list[str] = []

    fired.append("DescribeRegions")
    regions = [r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]]

    groups: dict[str, str] = {}
    fired.append("DescribeSecurityGroups")
    for page in ec2.get_paginator("describe_security_groups").paginate(
            Filters=[{"Name": "vpc-id", "Values": [est["outputs"]["VpcId"]]}]):
        for sg in page["SecurityGroups"]:
            groups[sg["GroupId"]] = sg["GroupName"]

    attached: set[str] = set()
    fired.append("DescribeNetworkInterfaces")
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        for eni in page["NetworkInterfaces"]:
            for grp in eni.get("Groups", []):
                attached.add(grp["GroupId"])

    unused = {gid: name for gid, name in groups.items() if gid not in attached}

    non_default = sorted(gid for gid, name in unused.items() if name != "default")

    # Rule references separate "unattached" from "unused".
    fired.append("DescribeSecurityGroupsByReference")
    referenced_id = est["outputs"]["ReferencedGroupId"]
    referrers = sorted(
        g["GroupId"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "ip-permission.group-id", "Values": [referenced_id]}]
        )["SecurityGroups"]
    )
    orphan_referrers = sorted(
        g["GroupId"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "ip-permission.group-id",
                      "Values": [est["outputs"]["OrphanGroupId"]]}]
        )["SecurityGroups"]
    )

    assert len(regions) > 0, "the region enumeration returned nothing, so the derivation has no loop bound"

    return (
        {
            "unused": sorted(unused),
            "total": len(unused),
            "defaults": sum(1 for name in unused.values() if name == "default"),
            "example_non_default": non_default[0] if non_default else None,
            "referenced_is_unattached": referenced_id not in attached,
            "referrers_of_referenced": referrers,
            "orphan_referrers": orphan_referrers,
        },
        tuple(fired),
    )


def _unused_by_eni(ctx, region: str) -> dict:
    """The enabled regions and the ENI-unattached groups, scoped to the estate VPC so the result
    does not depend on other groups in the account.
    """
    ec2 = ctx.client("ec2")
    regions = [r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]]

    sg_ids: set[str] = set()
    for page in ec2.get_paginator("describe_security_groups").paginate(
            Filters=[{"Name": "vpc-id", "Values": [_vpc_of(ctx)]}]):
        for sg in page["SecurityGroups"]:
            sg_ids.add(sg["GroupId"])

    attached: set[str] = set()
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        for eni in page["NetworkInterfaces"]:
            for grp in eni.get("Groups", []):
                attached.add(grp["GroupId"])

    return {
        "regions": frozenset(regions),
        "unattached_in_vpc": frozenset(sg_ids - attached),
    }


def _vpc_of(ctx) -> str:
    """The estate VPC id, stored on ctx by the deploy phase."""
    return ctx._sim2real_usg_vpc  # noqa: SLF001 - set by _deploy_estate in this module


class _UsgTrajectory:
    #: The operations the solve phase must fire, in order.
    OPS = (
        "DescribeRegions",
        "DescribeSecurityGroups",
        "DescribeNetworkInterfaces",
        "DescribeSecurityGroupsByReference",
    )

    #: Every field the derivation must produce; the values are derived at run time.
    ANSWER_KEYS = (
        "unused",
        "total",
        "defaults",
        "example_non_default",
        "referenced_is_unattached",
        "referrers_of_referenced",
        "orphan_referrers",
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase, since a check records a single verdict."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=600.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"] if stacks else "GONE"


def _offered_az(ctx) -> str:
    """An AZ that offers t3.micro; a zone the service picks may not offer it."""
    ec2 = ctx.client("ec2")
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offerings)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers t3.micro"
    return azs[0]


def _deploy_estate(ctx) -> dict:
    """Create the estate stack, registering its delete before the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-usg-e2e-")
    state = {"deleted": None}
    out_of_band = {"group": None, "perm": None}

    def _drop_out_of_band() -> int:
        """Remove the out-of-band referrer group; returns 0 once it is gone (idempotent)."""
        if out_of_band["group"] is None:
            return 0
        gid, perm = out_of_band["group"], out_of_band["perm"]
        try:
            if perm is not None:
                with contextlib.suppress(ClientError):
                    ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[perm])
            ec2.delete_security_group(GroupId=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                return 1
        out_of_band["group"] = None
        return 0

    def _drop_out_of_band_net() -> None:
        try:
            if _drop_out_of_band() != 0:
                raise RuntimeError(
                    f"out-of-band security group {out_of_band['group']} not removed"
                )
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"out-of-band cleanup raised {type(exc).__name__}: {exc}"
                ) from exc

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    # Registered BEFORE the create, and before the out-of-band net so LIFO drops the dependency
    # first: the stack delete cannot succeed while an external rule references its groups.
    ctx.on_cleanup(_delete_net)
    ctx.on_cleanup(_drop_out_of_band_net)

    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "ZoneName", "ParameterValue": _offered_az(ctx)}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                        "ROLLBACK_FAILED", "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    ctx._sim2real_usg_vpc = outputs["VpcId"]  # noqa: SLF001 - read by _vpc_of in this module

    # A group outside the stack whose rule references a group inside it, blocking the stack delete.
    external = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-external-"),
        Description="out of band referrer that blocks the stack delete until cleanup removes it",
        VpcId=outputs["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group",
                             "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    perm = {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
            "UserIdGroupPairs": [{"GroupId": outputs["ReferencedGroupId"]}]}
    out_of_band["group"], out_of_band["perm"] = external, perm
    ec2.authorize_security_group_ingress(GroupId=external, IpPermissions=[perm])

    return {"stack": stack, "outputs": outputs, "region": ctx.region,
            "external_group": external,
            "destroy": _delete, "drop_out_of_band": _drop_out_of_band}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
