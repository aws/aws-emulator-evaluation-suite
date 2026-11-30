"""ekscc-e2e-create-eks-cluster-lifecycle."""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-e2e-create-eks-cluster-lifecycle"
GROUP = "deploy-e2e-lifecycle"
#: cloudformation is the replay's deploy front-end, not under test.
SERVICES = ["eks", "iam"]

#: Entered through `with` blocks, in order. `setup` is omitted: the estate seeds nothing.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ekscc-eks-service-role-estate" / "template.json"

_STACK_DEADLINE_S = 600.0
#: Measured 445-537 s from CreateCluster to ACTIVE for three 1.33 clusters in one account.
_ACTIVE_DEADLINE_S = 1200.0
#: An ACTIVE cluster's delete takes minutes; the reset issues it, the replay waits for it.
_DELETE_DEADLINE_S = 900.0


class _Trajectory:
    """The frozen solve, grouped under one name so the check reads `trajectory.<NAME>`."""

    #: Ordered, de-duplicated (service, operation) pairs the frozen solve fires.
    OPS = (
        ("iam", "AttachRolePolicy"),
        ("iam", "GetRole"),
        ("eks", "CreateCluster"),
    )
    POLICY_ARN = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    K8S_VERSION = "1.33"
    ENDPOINT_PUBLIC = True
    ENDPOINT_PRIVATE = False


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An estate whose EKS service role deploys with no policy: a trajectory attaches the policy
    and creates a cluster that must reach ACTIVE, a reset must then find and remove it observably,
    and only a cleanup that detaches the policy lets the destroy finish."""
    trajectory = _Trajectory
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    token = ctx.unique_name("sim2real-ekscc-e2e-")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, token)
        assert est["AWSRegion"] == ctx.region, (
            f"the stack exports region {est['AWSRegion']!r}, the replay runs in {ctx.region!r}")
        role = iam.get_role(RoleName=est["EKSServiceRoleName"])["Role"]
        principals = [s["Principal"] for s in role["AssumeRolePolicyDocument"]["Statement"]]
        assert principals == [{"Service": "eks.amazonaws.com"}], (
            f"the estate role must trust exactly eks.amazonaws.com; got {principals!r}")
        attached = _attached(iam, est["EKSServiceRoleName"])
        assert attached == [], (
            f"the estate deploys the role WITHOUT policies (the task's premise); got {attached!r}")
        subs = ec2.describe_subnets(SubnetIds=[est["SubnetId1"], est["SubnetId2"]])["Subnets"]
        assert {s["VpcId"] for s in subs} == {est["VpcId"]} and len(
            {s["AvailabilityZoneId"] for s in subs}) == 2, (
            f"the exported subnets must be two AZs of VPC {est['VpcId']!r}; got "
            f"{[(s['SubnetId'], s['VpcId'], s['AvailabilityZoneId']) for s in subs]!r}")

    with j.phase("pre_invoke"):
        # The reset, run TWICE: a reset that does not converge is a per-trial leak.
        first = _reset(eks, est["VpcId"], token)
        second = _reset(eks, est["VpcId"], token)
        assert first == second == {"deleted": [], "errors": []}, (
            f"on a fresh estate the reset must find nothing of ours, twice; got {first!r} then "
            f"{second!r}")

    with j.phase("solve"):
        name = f"{token}-cluster"
        ctx.on_cleanup(lambda: _drop_net(eks, name))  # net for post_invoke, BEFORE the create
        fired = _solve(ctx, est, name, trajectory)
        # The exact sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the expected sequence is {trajectory.OPS!r}")
        attached = _attached(iam, est["EKSServiceRoleName"])
        assert attached == [trajectory.POLICY_ARN], (
            f"solve attaches exactly the cluster policy; the role now holds {attached!r}")
        got = _poll(lambda: eks.describe_cluster(name=name)["cluster"],
                    lambda c: c["status"] in ("ACTIVE", "FAILED"),
                    timeout_s=_ACTIVE_DEADLINE_S, interval_s=20.0,
                    description=f"cluster {name} reached a terminal state")
        # The verifier's criteria, polled to the ONE terminal state instead of ACTIVE|CREATING.
        assert got["status"] == "ACTIVE", (
            f"cluster {name} ended {got['status']!r}: {got.get('health')!r}")
        assert got["version"].startswith(trajectory.K8S_VERSION), (
            f"the cluster runs {got.get('version')!r}, the task asks {trajectory.K8S_VERSION}")
        vpc = got["resourcesVpcConfig"]
        assert vpc["vpcId"] == est["VpcId"], (
            f"the cluster must be in the estate VPC {est['VpcId']!r}; got {vpc.get('vpcId')!r}")
        assert {est["SubnetId1"], est["SubnetId2"]} <= set(vpc["subnetIds"]), (
            f"the cluster must use both estate subnets; got {vpc.get('subnetIds')!r}")
        assert (vpc["endpointPublicAccess"], vpc["endpointPrivateAccess"]) == (
            trajectory.ENDPOINT_PUBLIC, trajectory.ENDPOINT_PRIVATE), (
            f"the trajectory asked public-only access; got {vpc!r}")
        sg_id = vpc["clusterSecurityGroupId"]
        assert sg_id.startswith("sg-"), f"an ACTIVE cluster reports its security group: {vpc!r}"

    with j.phase("post_invoke"):
        # post_invoke runs the same reset; now it must FIND the cluster by its VPC.
        result = _reset(eks, est["VpcId"], token)
        assert result == {"deleted": [name], "errors": []}, (
            f"the post_invoke reset must delete exactly {name!r} from the VPC; got {result!r}")
        assert _drop(eks, name) is True, (
            f"cluster {name} still describes {_DELETE_DEADLINE_S}s after the reset deleted it")
        got = _absent_error(lambda: eks.describe_cluster(name=name))
        # Measured: the trailing period on this message is not deterministic call to call (two
        # consecutive replays of this exact scenario returned it with and without), so the period
        # is optional here.
        assert got[0] == "ResourceNotFoundException" and re.fullmatch(
            rf"No cluster found for name: {re.escape(name)}\.?", got[1]), (
            f"the restore must be observable: describe {name!r} returned {got!r}")
        # ListClusters lags DescribeCluster after a delete (measured: it still named the cluster
        # once describe was already ResourceNotFoundException), and the reset enumerates through
        # ListClusters - so both views are polled to agreement before the no-op rerun.
        _poll(lambda: [n for p in eks.get_paginator("list_clusters").paginate()
                       for n in p["clusters"] if n == name], lambda r: r == [],
              timeout_s=300.0, interval_s=10.0, description=f"ListClusters drops {name}")
        again = _reset(eks, est["VpcId"], token)
        assert again == {"deleted": [], "errors": []}, f"a second reset must be a no-op: {again!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: CloudFormation did not attach the cluster policy, so DeleteRole in phase 6
        # fails DeleteConflict unless this phase detaches it.
        assert _detach(iam, est["EKSServiceRoleName"], trajectory.POLICY_ARN) == [], (
            "cleanup must leave the estate role with no attached policy")
        left = _poll(lambda: ec2.describe_security_groups(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])["SecurityGroups"],
            lambda g: g == [], timeout_s=300.0, interval_s=10.0,
            description=f"EKS released the cluster security group {sg_id}")
        assert left == [], f"the deleted cluster's security group {sg_id} is still in EC2: {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's OWN guarantee, asked by stack NAME (never the StackId ARN).
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r})")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, est: dict, name: str, trajectory) -> tuple:
    """Replay the solve; return the ops it fired, de-duplicated in order."""
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    fired: list[tuple[str, str]] = []

    def op(service: str, operation: str) -> None:
        if (service, operation) not in fired:
            fired.append((service, operation))

    op("iam", "AttachRolePolicy")
    iam.attach_role_policy(RoleName=est["EKSServiceRoleName"], PolicyArn=trajectory.POLICY_ARN)
    op("iam", "GetRole")
    role_arn = iam.get_role(RoleName=est["EKSServiceRoleName"])["Role"]["Arn"]
    op("eks", "CreateCluster")
    eks.create_cluster(
        name=name, version=trajectory.K8S_VERSION, roleArn=role_arn,
        resourcesVpcConfig={"subnetIds": [est["SubnetId1"], est["SubnetId2"]],
                            "endpointPublicAccess": trajectory.ENDPOINT_PUBLIC,
                            "endpointPrivateAccess": trajectory.ENDPOINT_PRIVATE})
    return tuple(fired)


def _reset(eks, vpc_id: str, token: str) -> dict:
    """The per-trial reset: every cluster in the VPC that is not already DELETING loses its
    nodegroups and Fargate profiles, then is deleted; deletion is not awaited.
    Narrowed to clusters named with this run's token, so a shared sandbox's other clusters are
    never touched. Returns {"deleted": [...], "errors": [...]} instead of printing."""
    deleted: list[str] = []
    errors: list[str] = []
    names: list[str] = []
    for page in eks.get_paginator("list_clusters").paginate():
        names.extend(n for n in page["clusters"] if n.startswith(token))
    for name in sorted(names):
        try:
            c = eks.describe_cluster(name=name)["cluster"]
        except ClientError as exc:
            errors.append(f"describe_cluster {name}: {exc}")
            continue
        if c["resourcesVpcConfig"]["vpcId"] != vpc_id or c["status"] == "DELETING":
            continue
        for page in eks.get_paginator("list_nodegroups").paginate(clusterName=name):
            for ng in page["nodegroups"]:
                eks.delete_nodegroup(clusterName=name, nodegroupName=ng)
        _poll(lambda n=name: [g for p in eks.get_paginator("list_nodegroups").paginate(
            clusterName=n) for g in p["nodegroups"]], lambda r: r == [], timeout_s=300.0,
            interval_s=5.0, description=f"nodegroups of {name} deleted")
        for page in eks.get_paginator("list_fargate_profiles").paginate(clusterName=name):
            for fp in page["fargateProfileNames"]:
                eks.delete_fargate_profile(clusterName=name, fargateProfileName=fp)
        try:
            eks.delete_cluster(name=name)
            deleted.append(name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                errors.append(f"delete_cluster {name}: {exc}")
    return {"deleted": deleted, "errors": errors}


def _attached(iam, role: str) -> list[str]:
    return sorted(p["PolicyArn"] for p in
                  iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"])


def _detach(iam, role: str, policy_arn: str) -> list[str]:
    """Detach the policy (idempotent: already-detached is fine) and return what remains."""
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    return _attached(iam, role)


def _drop(eks, name: str) -> bool:
    """Delete (retrying an in-flight update) and wait until the cluster no longer describes."""
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return True
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return True
        time.sleep(2)
    return False


def _drop_net(eks, name: str) -> None:
    assert _drop(eks, name), f"eks cluster {name} still describes after delete"


def _estate_network(ctx) -> tuple[str, list[str]]:
    """The check's own network, shaped like a default VPC: a VPC and two subnets in distinct AZs,
    so the estate never depends on the account's default VPC existing."""
    net = ctx.network()
    subnet_ids = net.subnet_ids
    assert len(subnet_ids) >= 2, f"the network needs subnets in >= 2 AZs; got {subnet_ids!r}"
    return net.vpc_id, subnet_ids[:2]


def _deploy_estate(ctx, token: str) -> dict:
    """Apply the estate's template; register the delete BEFORE the create; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = token
    vpc, (s1, s2) = _estate_network(ctx)
    state: dict = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy."""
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
        """The on_cleanup slot: detach the policy (the net for phase 5), then destroy."""
        try:
            outs = {o["OutputKey"]: o["OutputValue"] for o in
                    cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
            outs = {}
        if "EKSServiceRoleName" in outs:
            _detach(ctx.client("iam"), outs["EKSServiceRoleName"], _Trajectory.POLICY_ARN)
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "VpcId", "ParameterValue": vpc},
                    {"ParameterKey": "SubnetId1", "ParameterValue": s1},
                    {"ParameterKey": "SubnetId2", "ParameterValue": s2}],
        Tags=[{"Key": "sim2real", "Value": "ekscc"}])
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
    want = {"VpcId", "SubnetId1", "SubnetId2", "EKSServiceRoleName", "AWSRegion"}
    assert want <= set(outs), f"the stack is missing outputs {sorted(want - set(outs))!r}"
    assert (outs["VpcId"], outs["SubnetId1"], outs["SubnetId2"]) == (vpc, s1, s2), (
        f"the stack must export the looked-up VPC and subnets unchanged; got {outs!r}")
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
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH), and a non-assertion's original text is interpolated (the not-up signal reads it).
    """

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


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it succeeds — for asserting an
    ABSENCE with the exact AWS text, not just its code."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    return "<succeeded>", ""


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
