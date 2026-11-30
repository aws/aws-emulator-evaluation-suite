"""e2e-asgeni-secondary-eni-attach-failure-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-asgeni-secondary-eni-attach-failure-lifecycle"

#: A deploy-then-destroy lifecycle check.
GROUP = "deploy-e2e-lifecycle"

#: The check's SUBJECT services. CloudFormation is infrastructure of the replay, not the subject.
SERVICES = ["autoscaling", "ec2", "iam"]

#: SIX phases:
#:   deploy      -- stand up the VPC, ASG, launch template and secrets-only role
#:                  (deployments/asgeni-helper/template.json)
#:   pre_invoke  -- scale the group to one live instance
#:   solve       -- run the fixed diagnosis sequence below
#:   post_invoke -- scale to zero, wait for termination
#:   cleanup     -- the launched instance's interface must be released (it gates destroy)
#:   destroy     -- delete the stack
#: There is no setup phase: the stack carries no custom resource or BucketDeployment, so nothing
#: needs seeding before deploy.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "asgeni-helper" / "template.json"

#: The stack poll budget, in seconds: a two-AZ VPC, IAM role + profile, a launch template and an
#: Auto Scaling group to create and delete. Also the declared >300 s deadline that lifts the suite's
#: per-check budget.
_STACK_DEADLINE_S = 900

#: The pre_invoke and post_invoke phases each poll up to 480 s for the group to converge.
_SCALE_DEADLINE_S = 480

_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]
_SECRETS_ACTIONS = ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"]
_ENI_ACTIONS = ["ec2:CreateNetworkInterface", "ec2:CreateNetworkInterfacePermission",
                "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
                "ec2:DescribeSecurityGroups"]


# ===== the diagnosis sequence =====
# A fixed sequence of SDK operations that must derive, from the group name alone, both root causes:
# the stale Customer-SG/Customer-Subnet tags and the secrets-only role. The calls are fixed; every
# value they address is a derivation over what the previous call returned at run time.
#
# Two notable choices, each named in its OPS entry:
#   * the Purpose-tag lookups are scoped to the group's own VPC (one DescribeSubnets on the group's
#     VPCZoneIdentifier), because an account-wide lookup's `[0]` is ambiguous in a shared
#     account where another run may hold an identically tagged group;
#   * one SimulatePrincipalPolicy over the five ENI actions, so "missing EC2 permissions" is a
#     computed decision rather than an absence of strings.
_TRAJ_OPS = (
    ("autoscaling", "DescribeAutoScalingGroups[Tags[?Key=='Customer-SG'].Value]"),
    ("autoscaling", "DescribeAutoScalingGroups[Tags[?Key=='Customer-Subnet'].Value]"),
    ("ec2", "DescribeSecurityGroups[Filters=group-id:<Customer-SG tag>]"),
    ("ec2", "DescribeSubnets[Filters=subnet-id:<Customer-Subnet tag>]"),
    ("ec2", "DescribeSubnets[SubnetIds=<VPCZoneIdentifier>] (deviation: VPC scope)"),
    ("ec2", "DescribeSecurityGroups[Filters=tag:Purpose=Customer-Secondary-ENI-Security,vpc-id]"),
    ("ec2", "DescribeSubnets[Filters=tag:Purpose=Customer-Secondary-ENI-Attachment,vpc-id]"),
    ("autoscaling", "DescribeAutoScalingGroups[LaunchTemplate.LaunchTemplateId]"),
    ("ec2", "DescribeLaunchTemplateVersions[Versions=$Latest]"),
    ("iam", "GetInstanceProfile[<ARN last segment>]"),
    ("iam", "ListRolePolicies"),
    ("iam", "ListAttachedRolePolicies"),
    ("iam", "GetRolePolicy"),
    ("iam", "SimulatePrincipalPolicy[ENI actions] (addition)"),
)


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys a stack whose Auto Scaling group carries stale Customer-SG/Customer-Subnet tags, scales it to one live instance, and runs a diagnosis sequence that must derive from the group name alone that the tagged ids no longer exist and that the launched role is denied every secondary-ENI action.
    Scales the group back to zero, releases the instance's interface, and destroys the stack.
    """
    prefix = ctx.unique_name("sim2real-asgeni-e2e-")
    names = {"Prefix": prefix, "RoleName": f"{prefix}-role", "LaunchTemplateName": f"{prefix}-lt",
             "AutoScalingGroupName": f"{prefix}-asg"}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        stale = _mint_stale_ids(ctx)
        est = _deploy_estate(ctx, {**names, "CustomerSGTagValue": stale["sg"],
                                   "CustomerSubnetTagValue": stale["subnet"]})
        out = est["outputs"]
        ec2 = ctx.client("ec2")
        asg = ctx.client("autoscaling")
        iam = ctx.client("iam")
        assert (out["AutoScalingGroupName"], out["InstanceRoleName"]) == (
            names["AutoScalingGroupName"], names["RoleName"]), (
            f"the stack's name outputs are {out!r}, expected the parameters {names!r}"
        )
        group = asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[out["AutoScalingGroupName"]])["AutoScalingGroups"]
        assert len(group) == 1, f"the deployed group describes as {group!r}"
        g = group[0]
        assert (g["MinSize"], g["MaxSize"], g["DesiredCapacity"], g["Instances"]) == (0, 1, 0, []), (
            f"the deployed group is {(g['MinSize'], g['MaxSize'], g['DesiredCapacity'], g['Instances'])!r}, "
            f"expected the stable desired-0 baseline"
        )
        assert g["VPCZoneIdentifier"] == out["HelperSubnetId"], (
            f"the group launches into {g['VPCZoneIdentifier']!r}, expected the helper subnet "
            f"{out['HelperSubnetId']!r} only"
        )
        tagmap = {t["Key"]: t["Value"] for t in g["Tags"]}
        assert (tagmap.get("Customer-SG"), tagmap.get("Customer-Subnet")) == (
            stale["sg"], stale["subnet"]), (
            f"the deployed group's customer tags are {tagmap!r}, expected the minted stale ids"
        )
        assert all(t["PropagateAtLaunch"] for t in g["Tags"]), (
            f"every CDK Tags.of tag propagates at launch; got {g['Tags']!r}"
        )
        assert g["LaunchTemplate"]["LaunchTemplateId"] == out["LaunchTemplateId"], g["LaunchTemplate"]
        sgs = {s["GroupId"]: s for s in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [out["VPCId"]]}])["SecurityGroups"]}
        assert {out["HelperSecurityGroupId"], out["CustomerSecurityGroupId"]} <= set(sgs), (
            f"the VPC's groups {sorted(sgs)!r} lack the stack's helper/customer groups"
        )
        purpose = {t["Key"]: t["Value"] for t in sgs[out["CustomerSecurityGroupId"]].get("Tags", [])}
        assert purpose.get("Purpose") == "Customer-Secondary-ENI-Security", (
            f"the customer group's tags are {purpose!r}"
        )

    with j.phase("pre_invoke"):
        # Scale to one instance: Min=Desired=1, Max=max(Max, 1) in ONE call, then wait for a live
        # (Pending or InService) member.
        name = out["AutoScalingGroupName"]
        g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
        asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=1,
                                      MaxSize=max(g["MaxSize"], 1), DesiredCapacity=1)
        g = _poll(lambda: asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"][0],
            lambda x: any(i["LifecycleState"] in ("Pending", "InService") for i in x["Instances"]),
            timeout_s=float(_SCALE_DEADLINE_S), interval_s=10.0,
            description=f"group {name} has one live instance")
        live = [i for i in g["Instances"] if i["LifecycleState"] in ("Pending", "InService")]
        assert len(live) == 1, f"the max-1 group reports live members {live!r}"
        iid = live[0]["InstanceId"]
        inst = _poll(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0],
                     lambda i: i.get("BlockDeviceMappings") and any(
                         t["Key"] == "aws:autoscaling:groupName" for t in i.get("Tags", [])),
                     timeout_s=180.0, interval_s=5.0,
                     description=f"{iid} has its root volume and group tag")
        assert (inst["SubnetId"], [s["GroupId"] for s in inst["SecurityGroups"]]) == (
            out["HelperSubnetId"], [out["HelperSecurityGroupId"]]), (
            f"{iid} sits in {inst['SubnetId']!r} with {inst['SecurityGroups']!r}, expected the "
            f"helper subnet and helper group"
        )
        assert inst["IamInstanceProfile"]["Arn"] == out["InstanceProfileArn"], (
            f"{iid} launched with profile {inst.get('IamInstanceProfile')!r}, expected "
            f"{out['InstanceProfileArn']!r}"
        )
        assert inst["MetadataOptions"]["HttpTokens"] == "required", inst["MetadataOptions"]
        itags = {t["Key"]: t["Value"] for t in inst["Tags"]}
        assert (itags.get("Customer-SG"), itags.get("aws:autoscaling:groupName")) == (
            stale["sg"], name), f"{iid} carries tags {itags!r}"
        enis = sorted((n["Attachment"]["DeviceIndex"], n["SubnetId"]) for n in inst["NetworkInterfaces"])
        assert enis == [(0, out["HelperSubnetId"])], (
            f"{iid} has interfaces {enis!r}; it must have exactly its primary one -- no secondary "
            f"interface was ever attached"
        )
        root = [b["Ebs"]["VolumeId"] for b in inst["BlockDeviceMappings"]
                if b["DeviceName"] == "/dev/xvda"]
        assert len(root) == 1, f"{iid} block devices {inst['BlockDeviceMappings']!r}"
        vol = ec2.describe_volumes(VolumeIds=root)["Volumes"][0]
        assert (vol["Size"], vol["VolumeType"]) == (100, "gp3"), (
            f"{iid}'s root volume is {(vol['Size'], vol['VolumeType'])!r}, expected (100, 'gp3')"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, name)
        # The diagnosis sequence itself is graded, not decorative.
        assert fired == _TRAJ_OPS, f"the sequence fired {fired!r}, expected {_TRAJ_OPS!r}"
        assert (answer["sg_tag"], answer["subnet_tag"]) == (stale["sg"], stale["subnet"]), (
            f"the diagnosis read tags {(answer['sg_tag'], answer['subnet_tag'])!r}"
        )
        assert (answer["sg_tag_exists"], answer["subnet_tag_exists"]) == ([], []), (
            f"the tagged ids describe as {(answer['sg_tag_exists'], answer['subnet_tag_exists'])!r}; "
            f"root cause 1 is that they do not exist"
        )
        assert answer["real_sg"] == [out["CustomerSecurityGroupId"]], (
            f"the Purpose-tagged group lookup found {answer['real_sg']!r}, expected "
            f"[{out['CustomerSecurityGroupId']!r}]"
        )
        assert answer["real_subnet"] == [out["CustomerSubnetId"]], (
            f"the Purpose-tagged subnet lookup found {answer['real_subnet']!r}, expected "
            f"[{out['CustomerSubnetId']!r}]"
        )
        assert answer["role"] == out["InstanceRoleName"], (
            f"profile -> role resolved {answer['role']!r}, expected {out['InstanceRoleName']!r}"
        )
        assert (answer["actions"], answer["attached"]) == (_SECRETS_ACTIONS, []), (
            f"the role holds actions {answer['actions']!r} and managed policies "
            f"{answer['attached']!r}; root cause 2 is a secrets-only role"
        )
        assert answer["decisions"] == {a: "implicitDeny" for a in _ENI_ACTIONS}, (
            f"the ENI actions evaluate to {answer['decisions']!r}, expected implicitDeny for all five"
        )

    with j.phase("post_invoke"):
        # Scale to zero: Min=Desired=0, then wait until neither Auto Scaling nor EC2 (by the
        # group-name tag) sees a live instance.
        asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
        both = _poll(lambda: (
            asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0][
                "Instances"],
            [i["InstanceId"] for r in ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
                {"Name": "instance-state-name", "Values": _LIVE_STATES}])["Reservations"]
             for i in r["Instances"]]),
            lambda r: r == ([], []), timeout_s=float(_SCALE_DEADLINE_S), interval_s=10.0,
            description=f"{name} terminated cleanly")
        assert both == ([], []), f"after scale-in: group members / live EC2 instances {both!r}"
        state = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]
        assert state["Name"] == "terminated", f"{iid} reports state {state!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic: a terminated instance's interface lingers for a while, and
        # while it does the stack's subnet and group deletes fail DependencyViolation, so destroy
        # would DELETE_FAIL. Graded here because a defect found only by a net never fails a check.
        left = _poll(lambda: _vpc_enis(ctx, out["VPCId"]), lambda e: e == [], timeout_s=300.0,
                     interval_s=5.0, description=f"{iid}'s interface released")
        assert left == [], f"the VPC still holds interfaces {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_code(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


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


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _mint_stale_ids(ctx) -> dict:
    """A security-group id and a subnet id that existed in this region and were deleted.

    The deployed stack's Customer-SG/Customer-Subnet tags must name ids that do not exist; minting
    them makes that true in any account. The scratch VPC is deleted at once, and its net tolerates
    not-found.
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.99.0.0/16")
    ids = {"sg": _deleted_sg(ctx, net), "subnet": _deleted_subnet(ctx, net, 1)}
    ec2.delete_vpc(VpcId=net["vpc"])
    return ids


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, params: dict) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = f"{params['Prefix']}-stk"
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: calls the same delete; a failed delete raises (RF-H3)."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Capabilities=["CAPABILITY_NAMED_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _solve(ctx, name: str) -> tuple[dict, tuple]:
    """Run the diagnosis sequence; return (what it derived, the ops it fired, in order).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(i):
        fired.append(_TRAJ_OPS[i])

    def group():
        return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]

    def tag(g, key):
        return next((t["Value"] for t in g.get("Tags", []) if t["Key"] == key), None)

    op(0)
    sg_tag = tag(group(), "Customer-SG")
    op(1)
    subnet_tag = tag(group(), "Customer-Subnet")
    op(2)
    sg_exists = [s["GroupId"] for s in ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [sg_tag]}])["SecurityGroups"]]
    op(3)
    sub_exists = [s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": [subnet_tag]}])["Subnets"]]
    op(4)
    zone = group()["VPCZoneIdentifier"].split(",")
    vpc = ec2.describe_subnets(SubnetIds=zone)["Subnets"][0]["VpcId"]
    vpcf = {"Name": "vpc-id", "Values": [vpc]}
    op(5)
    real_sg = [s["GroupId"] for s in ec2.describe_security_groups(Filters=[
        vpcf, {"Name": "tag:Purpose", "Values": ["Customer-Secondary-ENI-Security"]}])["SecurityGroups"]]
    op(6)
    real_sub = [s["SubnetId"] for s in ec2.describe_subnets(Filters=[
        vpcf, {"Name": "tag:Purpose", "Values": ["Customer-Secondary-ENI-Attachment"]}])["Subnets"]]
    op(7)
    lt_id = group()["LaunchTemplate"]["LaunchTemplateId"]
    op(8)
    arn = ec2.describe_launch_template_versions(LaunchTemplateId=lt_id, Versions=["$Latest"])[
        "LaunchTemplateVersions"][0]["LaunchTemplateData"]["IamInstanceProfile"]["Arn"]
    op(9)
    role = iam.get_instance_profile(InstanceProfileName=arn.rsplit("/", 1)[-1])[
        "InstanceProfile"]["Roles"][0]["RoleName"]
    op(10)
    inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
    op(11)
    attached = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
    actions: list[str] = []
    for pname in inline:
        op(12)
        doc = iam.get_role_policy(RoleName=role, PolicyName=pname)["PolicyDocument"]
        doc = json.loads(doc) if isinstance(doc, str) else doc
        for st in doc["Statement"]:
            acts = st["Action"]
            actions.extend([acts] if isinstance(acts, str) else acts)
    op(13)
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"
    sim = iam.simulate_principal_policy(PolicySourceArn=role_arn, ActionNames=_ENI_ACTIONS)
    decisions = {r["EvalActionName"]: r["EvalDecision"] for r in sim["EvaluationResults"]}
    return ({"sg_tag": sg_tag, "subnet_tag": subnet_tag, "sg_tag_exists": sg_exists,
             "subnet_tag_exists": sub_exists, "real_sg": real_sg, "real_subnet": real_sub,
             "role": role, "actions": sorted(actions), "attached": attached,
             "decisions": decisions}, tuple(fired))


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time, so cleanup can find it."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; a failure other than the resource's own not-found code raises.

    A resource the check already deleted on its happy path answers not-found here; that is not a
    leak.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
