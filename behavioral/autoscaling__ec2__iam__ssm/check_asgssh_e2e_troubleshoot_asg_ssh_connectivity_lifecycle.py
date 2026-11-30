"""asgssh-e2e-troubleshoot-asg-ssh-connectivity-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-e2e-troubleshoot-asg-ssh-connectivity-lifecycle"

#: `e2e` and `lifecycle` mark the phased shape; the leading `deploy` pairs it with deployments/.
GROUP = "deploy-e2e-lifecycle"

#: The task's subject services; cloudformation is only the deploy/destroy front end.
SERVICES = ["autoscaling", "ec2", "iam", "ssm"]

#: Six phases; there is no `setup` phase because the estate needs no seeding. A literal tuple, never
#: a dispatch table, so each phase's body stays visible in run().
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "asgssh-private-asg-estate" / "template.json"

_STACK_DEADLINE_S = 1200.0
_SCALE_DEADLINE_S = 480.0
_REGISTER_DEADLINE_S = 600.0


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deploy an empty ASG stack, scale to one, re-derive the three SSH root causes from live state
    (no key pair, private subnet without public IP, ACL rule 50 denying tcp/22), prove SSM
    reachability with StartSession, then drain, end the session and destroy the stack."""
    trajectory = _Trajectory
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    # The template has no physical names; SSM interface endpoints replace a NAT gateway, so the
    # instance stays private with no public IP while Session Manager still works.
    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        group = _group(asg, est["AutoScalingGroupName"])
        assert (group["MinSize"], group["MaxSize"], group["DesiredCapacity"], group["Instances"]) == (
            0, 1, 0, []), (
            f"the stack deploys the group empty (0/1/0, no instances) so the baseline is stable; "
            f"got {(group['MinSize'], group['MaxSize'], group['DesiredCapacity'], group['Instances'])!r}")
        assert group["VPCZoneIdentifier"] == est["PrimarySubnetId"], (
            f"the group should launch into {est['PrimarySubnetId']!r}; got {group['VPCZoneIdentifier']!r}")

    with j.phase("pre_invoke"):
        # Min=Desired=1 with Max raised to at least 1, then wait for one live instance.
        _scale(asg, est["AutoScalingGroupName"], 1)
        live = _in_service(asg, est["AutoScalingGroupName"], 1)
        assert len(live) == 1, f"pre_invoke should leave exactly one InService instance; got {live!r}"

    made: dict = {}
    with j.phase("solve"):
        ctx.on_cleanup(lambda: _end_session_net(ssm, made))  # BEFORE the session solve opens
        fired, answer = _solve(ctx, est["AutoScalingGroupName"], trajectory)
        # The fixed call sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        assert answer["instance"] == live[0], (
            f"the trajectory found instance {answer['instance']!r}; pre_invoke launched {live[0]!r}")
        # Root cause 1: no key pair on the template the group launches from.
        assert answer["key"] is None, f"the $Latest template data carries KeyName {answer['key']!r}"
        # Root cause 2: a private subnet that maps no public IP, and an instance without one.
        assert (answer["subnet"], answer["cidr"], answer["map_public"]) == (
            est["PrimarySubnetId"], trajectory.SUBNET_CIDR, False), (
            f"the derived subnet/CIDR/MapPublicIpOnLaunch read "
            f"{(answer['subnet'], answer['cidr'], answer['map_public'])!r}")
        inst = _instance(ec2, answer["instance"])
        assert "PublicIpAddress" not in inst, (
            f"the instance must have no public address; got {inst.get('PublicIpAddress')!r}")
        # Root cause 3: the subnet's ACL denies inbound tcp/22 at rule 50.
        assert (answer["nacl"], answer["deny_rule"]) == (est["PrivateSubnetNaclId"], 50), (
            f"the derived ACL and deny rule read {(answer['nacl'], answer['deny_rule'])!r}")
        # The remedy, derived: the instance's role carries the SSM core policy...
        assert (answer["profile"], answer["role"], answer["ssm_policy"]) == (
            est["InstanceProfileName"], est["InstanceRoleName"], trajectory.SSM_POLICY_NAME), (
            f"the derived profile/role/policy read "
            f"{(answer['profile'], answer['role'], answer['ssm_policy'])!r}")
        # ...and it is REAL: the instance registers over the endpoints and accepts a session.
        ping = _poll(lambda: _ssm_ping(ssm, [answer["instance"]]),
                     lambda p: p.get(answer["instance"]) == "Online",
                     timeout_s=_REGISTER_DEADLINE_S, interval_s=10.0,
                     description=f"{answer['instance']} Online in SSM through the endpoints")
        assert ping == {answer["instance"]: "Online"}, f"SSM reports {ping!r}"
        session = ssm.start_session(Target=answer["instance"])
        made["session"] = session["SessionId"]
        assert session.get("TokenValue"), f"StartSession returned no token: {sorted(session)!r}"

    with j.phase("post_invoke"):
        # Back to 0, and wait until BOTH views agree nothing is live.
        _scale(asg, est["AutoScalingGroupName"], 0)
        views = _drained(asg, ec2, est["AutoScalingGroupName"])
        assert views == ([], []), f"post_invoke left ASG/EC2 views {views!r}"
        state = _instance(ec2, answer["instance"])["State"]["Name"]
        assert state == "terminated", f"the scaled-in instance reads {state!r}"

    with j.phase("cleanup"):
        # What solve created is the session; ending it must be observable as no longer Active.
        assert _end_session(ssm, made) == 0, f"TerminateSession failed for {made!r}"
        active = _poll(lambda: _sessions(ssm, answer["instance"], "Active"),
                       lambda a: made["session"] not in a, timeout_s=180.0, interval_s=10.0,
                       description=f"session {made['session']} no longer Active")
        assert made["session"] not in active, f"the session is still Active: {active!r}"
        history = _poll(lambda: _sessions(ssm, answer["instance"], "History"),
                        lambda h: made["session"] in h, timeout_s=180.0, interval_s=10.0,
                        description=f"session {made['session']} recorded in History")
        assert made["session"] in history, f"the ended session is not in History: {history!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # By stack NAME: the StackId form still succeeds after DELETE_COMPLETE.
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == expected, (
            f"CloudFormation must refuse to describe resources of the deleted stack "
            f"{est['stack']!r} with {expected!r}; got {got!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== inlined estate: call sequence =====
# The diagnosis CALL SEQUENCE is fixed as SDK operations; every value it rests on (the key, the
# subnet, the ACL, the rule number, the role, the policy) is derived at run time from live state.
class _Trajectory:
    """The fixed call sequence, read as `trajectory.<NAME>`."""

    #: Ordered, de-duplicated (service, operation) pairs the solve fires.
    OPS = (
        ("autoscaling", "DescribeAutoScalingGroups"),
        ("ec2", "DescribeInstances"),
        ("ec2", "DescribeNetworkAcls"),
        ("ec2", "DescribeLaunchTemplateVersions"),
        ("iam", "GetInstanceProfile"),
        ("iam", "ListAttachedRolePolicies"),
        ("ec2", "DescribeSubnets"),
    )
    SSM_POLICY_NAME = "AmazonSSMManagedInstanceCore"
    #: The private subnet's CIDR, which the reference answer names.
    SUBNET_CIDR = "172.25.0.0/24"


def _solve(ctx, asg_name: str, trajectory) -> tuple[tuple, dict]:
    """Run the call sequence; return the ops it fired and what it derived."""
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("autoscaling", "DescribeAutoScalingGroups")
    group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[asg_name])["AutoScalingGroups"][0]
    lt_id = group["LaunchTemplate"]["LaunchTemplateId"]
    instance_id = group["Instances"][0]["InstanceId"]
    op("ec2", "DescribeInstances")
    subnet = ec2.describe_instances(
        InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["SubnetId"]
    op("ec2", "DescribeNetworkAcls")
    acls = ec2.describe_network_acls(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"]
    nacl = acls[0]["NetworkAclId"] if acls else None
    op("ec2", "DescribeLaunchTemplateVersions")
    data = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["$Latest"])["LaunchTemplateVersions"][0]["LaunchTemplateData"]
    profile = (data.get("IamInstanceProfile") or {}).get("Name")
    op("iam", "GetInstanceProfile")
    role = iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"][0]["RoleName"]
    op("iam", "ListAttachedRolePolicies")
    attached = []
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role):
        attached += [p["PolicyName"] for p in page["AttachedPolicies"]]
    op("ec2", "DescribeSubnets")
    sub = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]
    op("ec2", "DescribeNetworkAcls")
    entries = ec2.describe_network_acls(NetworkAclIds=[nacl])["NetworkAcls"][0]["Entries"]
    denies = sorted(e["RuleNumber"] for e in entries if not e["Egress"]
                    and e["RuleAction"] == "deny" and (e.get("PortRange") or {}).get("From") == 22)
    return tuple(fired), {
        "lt": lt_id, "instance": instance_id, "subnet": subnet, "nacl": nacl,
        "key": data.get("KeyName"), "profile": profile, "role": role,
        "ssm_policy": next((p for p in attached if p == trajectory.SSM_POLICY_NAME), None),
        "cidr": sub["CidrBlock"], "map_public": sub["MapPublicIpOnLaunch"],
        "deny_rule": denies[0] if denies else None,
    }


def _end_session(ssm, made: dict) -> int:
    """Idempotent-once by STATE: end the session solve opened."""
    if made.get("ended") or not made.get("session"):
        return 0
    try:
        resp = ssm.terminate_session(SessionId=made["session"])
        if resp.get("SessionId") != made["session"]:
            return 1
    except ClientError as exc:
        # post_invoke terminated the instance, which can end the session first; a second end is
        # then refused as "not in a valid state". The History read in cleanup grades the outcome.
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    made["ended"] = True
    return 0


def _end_session_net(ssm, made: dict) -> None:
    """The on_cleanup slot: same body; a session left open raises."""
    if _end_session(ssm, made) != 0:
        raise RuntimeError(f"session {made!r} not terminated")


def _sessions(ssm, target: str, state: str) -> list[str]:
    """Session ids for `target` in the Active or History view, paginated."""
    ids, kwargs = [], {"State": state, "Filters": [{"key": "Target", "value": target}]}
    while True:
        page = ssm.describe_sessions(**kwargs)
        ids += [s["SessionId"] for s in page.get("Sessions") or []]
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _deploy_estate(ctx) -> dict:
    """Apply the template, registering the delete BEFORE the create; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-asgssh-e2e-")
    state: dict = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the cleanup net below stays a real destroy."""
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
        """The on_cleanup slot: same body; a stack that does not reach DELETE_COMPLETE raises."""
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "EstateName", "ParameterValue": stack},
                    {"ParameterKey": "AvailabilityZone", "ParameterValue": _usable_az(ec2)}],
        Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    want = {"AutoScalingGroupName", "PrimarySubnetId", "PrivateSubnetNaclId", "InstanceProfileName",
            "InstanceRoleName"}
    assert want <= set(outs), f"the stack is missing outputs {sorted(want - set(outs))!r}"
    return {**outs, "stack": stack, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for a check that yields ONE verdict: the phase name rides in the exception
    message, and an AssertionError stays an AssertionError."""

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


# ===== self-contained helpers =====
def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    """Poll probe() until predicate(result); return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}")
        time.sleep(interval_s)


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} should return it once; got {groups!r}"
    return groups[0]


def _scale(asg, name: str, n: int) -> None:
    """Min=Desired=n, with Max raised to at least n."""
    current = _group(asg, name)["MaxSize"]
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=n,
                                  MaxSize=max(current, n), DesiredCapacity=n)


def _in_service(asg, name: str, n: int) -> list[str]:
    """Poll until the group reports `n` InService instances; return their ids."""
    group = _poll(lambda: _group(asg, name),
                  lambda g: len([i for i in g["Instances"] if i["LifecycleState"] == "InService"]) >= n,
                  timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
                  description=f"{name} reaching {n} InService instance(s)")
    return sorted(i["InstanceId"] for i in group["Instances"] if i["LifecycleState"] == "InService")


def _live_by_tag(ec2, name: str) -> list[str]:
    """EC2's own view: non-terminated instances carrying the group's aws:autoscaling tag."""
    ids = []
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}]):
        ids += [i["InstanceId"] for r in page["Reservations"] for i in r["Instances"]]
    return sorted(ids)


def _drained(asg, ec2, name: str) -> tuple[list, list]:
    """Barrier: BOTH the group and EC2 report nothing live."""
    return _poll(lambda: ([i["InstanceId"] for i in _group(asg, name)["Instances"]],
                          _live_by_tag(ec2, name)),
                 lambda v: v == ([], []), timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
                 description=f"{name} drained in both the ASG and the EC2 view")


def _instance(ec2, iid: str) -> dict:
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _ssm_ping(ssm, ids: list[str]) -> dict:
    """{instance id: PingStatus} for whichever of `ids` SSM knows, paginated."""
    seen, kwargs = {}, {"Filters": [{"Key": "InstanceIds", "Values": ids}]}
    while True:
        page = ssm.describe_instance_information(**kwargs)
        seen.update({i["InstanceId"]: i.get("PingStatus") for i in page["InstanceInformationList"]})
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
