"""e2e-asglf-diagnose-auto-scaling-group-launch-failure-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-asglf-diagnose-auto-scaling-group-launch-failure-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint's marker); the leading `deploy` makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is infrastructure of the replay (deploy/destroy);
#: iam is not listed: only the helper instance profile uses it, and nothing reads it.
SERVICES = ["autoscaling", "ec2", "kms"]

#: FOUR phases, the floor. `setup` is omitted: scan.json's scenario.setup_scripts is
#: [] and the ec2-u5j9r8syp stack has no seeding construct (its one Custom:: resource is the
#: escrow bucket's autoDeleteObjects, carved away with the bucket). `pre_invoke` and
#: `post_invoke` are omitted because the task ships neither hook (has_pre_invoke/has_post_invoke
#: false) -- it is read-only.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "asglf-helper-asg" / "template.json"

#: VPC + subnet + two SGs + IAM role/profile + KMS key + launch template + ASG (measured ~3 min).
_STACK_DEADLINE_S = 900


class _Trajectory:
    """The FROZEN solve sequence: SDK operations in first-issue order.

    Four CLI invocations, three distinct operations, verified against real AWS and held fixed as
    SDK calls. The argv is provenance only and executed by nobody. The derivation (which version,
    which block device, which key, which state) stays live in _solve and is asserted in run()
    against the deployed stack's outputs.
    """

    OPS = (
        ("autoscaling", "DescribeAutoScalingGroups"),
        ("ec2", "DescribeLaunchTemplateVersions"),
        ("kms", "DescribeKey"),
    )

    UPSTREAM_ARGV = (
        "aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names $ASG_NAME "
        "--query AutoScalingGroups[0].[MinSize,DesiredCapacity,MaxSize]",
        "aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names $ASG_NAME "
        "--query AutoScalingGroups[0].LaunchTemplate.[LaunchTemplateName,Version]",
        "aws ec2 describe-launch-template-versions --launch-template-name $LT_NAME --versions "
        "$LT_VERSION --query LaunchTemplateVersions[0].LaunchTemplateData.BlockDeviceMappings"
        "[?Ebs.KmsKeyId].Ebs.KmsKeyId | [0]",
        "aws kms describe-key --key-id $KMS_REF --query KeyMetadata.[KeyId,KeyState]",
    )

    #: The two root causes the reference answer names, keyed by the fact that establishes each.
    CAUSES = ("desired-capacity-zero", "launch-template-key-not-enabled")


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Deploy through destroy around a 0/1/0 Auto Scaling group whose launch template encrypts its
    root volume under a KMS key CloudFormation creates Disabled: the frozen sequence derives both
    root causes from that deployed state, and destroy leaves the key scheduled for deletion, not gone.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer at all on this target, and this lifecycle's deploy and "
        "destroy phases are CloudFormation; the missing tool is cloudformation")
    trajectory = _Trajectory
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        g = _group(ctx, out["AutoScalingGroupName"])
        assert (g["MinSize"], g["DesiredCapacity"], g["MaxSize"]) == (0, 0, 1), (
            f"deployed group bounds {(g['MinSize'], g['DesiredCapacity'], g['MaxSize'])!r}")
        assert g["LaunchTemplate"] == {"LaunchTemplateId": out["LaunchTemplateId"],
                                       "LaunchTemplateName": out["LaunchTemplateName"],
                                       "Version": "1"}, f"group template ref {g['LaunchTemplate']!r}"
        meta = kms.describe_key(KeyId=out["KmsKeyId"])["KeyMetadata"]
        assert (meta["KeyState"], meta["Enabled"]) == ("Disabled", False), (
            f"CloudFormation should create the key disabled: {(meta['KeyState'], meta['Enabled'])!r}")
        data = ec2.describe_launch_template_versions(
            LaunchTemplateId=out["LaunchTemplateId"], Versions=["1"])["LaunchTemplateVersions"][0][
            "LaunchTemplateData"]
        ebs = data["BlockDeviceMappings"][0]["Ebs"]
        assert (ebs.get("Encrypted"), ebs.get("KmsKeyId")) == (True, out["KmsKeyArn"]), (
            f"the template's root volume should be encrypted under the stack key: {ebs!r}")
        assert sorted(data["SecurityGroupIds"]) == sorted(
            [out["PlatformSecurityGroupId"], out["CustomerSecurityGroupId"]]), (
            f"template SGs {data['SecurityGroupIds']!r}")

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["AutoScalingGroupName"])
        # The frozen sequence is GRADED -- this sequence was sufficient and nothing
        # outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        want = {"bounds": (0, 0, 1), "template": (out["LaunchTemplateName"], "1"),
                "key_ref": out["KmsKeyArn"], "key": (out["KmsKeyId"], "Disabled"),
                "causes": trajectory.CAUSES}
        assert answer == want, f"the diagnosis derived {answer!r}, the deployed stack is {want!r}"

    with j.phase("cleanup"):
        # The task ships no post_invoke and solve is read-only, so there is nothing to restore;
        # this phase grades that the replay left the estate as deployed before destroy runs --
        # no launch was attempted, EC2 holds no instance under the group's tag, the key is still
        # Disabled, the template still has one version.
        name = out["AutoScalingGroupName"]
        acts = _activities(ctx, name)
        assert acts == [], f"the read-only replay triggered scaling activities: {acts!r}"
        tagged = [i["InstanceId"] for i in _group_instances_ec2(ctx, name)]
        assert tagged == [], f"EC2 holds instances under the group's tag: {tagged!r}"
        state = kms.describe_key(KeyId=out["KmsKeyId"])["KeyMetadata"]["KeyState"]
        assert state == "Disabled", f"the replay changed the key state to {state!r}"
        lts = ec2.describe_launch_templates(LaunchTemplateIds=[out["LaunchTemplateId"]])[
            "LaunchTemplates"]
        assert [t["LatestVersionNumber"] for t in lts] == [1], f"template versions: {lts!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) -- the delete did not release them")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        left = ctx.client("autoscaling").describe_auto_scaling_groups(
            AutoScalingGroupNames=[out["AutoScalingGroupName"]])["AutoScalingGroups"]
        assert left == [], f"the stack's group survived its stack: {left!r}"
        got = _absent_error(lambda: ec2.describe_launch_templates(
            LaunchTemplateIds=[out["LaunchTemplateId"]]))
        assert got == ("InvalidLaunchTemplateId.NotFound",
                       "At least one of the launch templates specified in the request does "
                       "not exist."), f"the stack's launch template survived its stack: {got!r}"
        meta = kms.describe_key(KeyId=out["KmsKeyId"])["KeyMetadata"]
        assert (meta["KeyState"], meta["Enabled"]) == ("PendingDeletion", False), (
            f"destroy should leave the key scheduled for deletion: {meta.get('KeyState')!r}")


def _solve(ctx, name: str) -> tuple[dict, tuple]:
    """Replay the frozen sequence; return (the derived diagnosis, the ops fired)."""
    fired: list[tuple[str, str]] = []

    def op(service: str, opname: str) -> None:
        if (service, opname) not in fired:
            fired.append((service, opname))

    op("autoscaling", "DescribeAutoScalingGroups")
    g = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    ref = g["LaunchTemplate"]
    op("ec2", "DescribeLaunchTemplateVersions")
    ver = ctx.client("ec2").describe_launch_template_versions(
        LaunchTemplateName=ref["LaunchTemplateName"], Versions=[ref["Version"]])[
        "LaunchTemplateVersions"][0]
    key_ref = [b["Ebs"]["KmsKeyId"] for b in ver["LaunchTemplateData"]["BlockDeviceMappings"]
               if b.get("Ebs", {}).get("KmsKeyId")][0]
    op("kms", "DescribeKey")
    meta = ctx.client("kms").describe_key(KeyId=key_ref)["KeyMetadata"]
    causes = []
    if g["DesiredCapacity"] == 0:
        causes.append("desired-capacity-zero")
    if meta["KeyState"] != "Enabled":
        causes.append("launch-template-key-not-enabled")
    answer = {"bounds": (g["MinSize"], g["DesiredCapacity"], g["MaxSize"]),
              "template": (ref["LaunchTemplateName"], ref["Version"]), "key_ref": key_ref,
              "key": (meta["KeyId"], meta["KeyState"]), "causes": tuple(causes)}
    return answer, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all."""
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-asglf-e2e-")
    tok = ctx.unique_name("sim2real-asglf-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in {
            "AvailabilityZone": _usable_az(ctx), "LaunchTemplateName": tok,
            "AutoScalingGroupName": tok, "EnvironmentId": tok}.items()],
        Tags=[{"Key": "sim2real", "Value": "asglf"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs.get("AutoScalingGroupName") == tok and outs.get("LaunchTemplateName") == tok, (
        f"the stack's outputs do not carry the run's names: {outs!r}")
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


# ===== self-contained helpers =====


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded poll to an observable condition. RAISES on the deadline, never returns a miss."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {groups!r}"
    return groups[0]


def _activities(ctx, name: str) -> list[dict]:
    return ctx.client("autoscaling").describe_scaling_activities(
        AutoScalingGroupName=name)["Activities"]


def _group_instances_ec2(ctx, name: str) -> list[dict]:
    """Every instance EC2 attributes to the group by its launch tag, any state."""
    out: list[dict] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]}]):
        out.extend(i for r in page["Reservations"] for i in r["Instances"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
