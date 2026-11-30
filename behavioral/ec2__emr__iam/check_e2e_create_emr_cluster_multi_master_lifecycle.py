"""e2e-create-emr-cluster-multi-master-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-create-emr-cluster-multi-master-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation is the deploy/destroy front-end, not under test.
SERVICES = ["ec2", "emr", "iam"]

#: No setup phase: the scenario has no setup scripts and the estate seeds nothing.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "emr-private-network" / "template.json"

#: A 3-primary m7g cluster takes about 4 minutes to reach WAITING; the tail is EC2 capacity.
_WAITING_DEADLINE_S = 1500


class _Trajectory:
    """The solve as SDK operations in first-issue order, plus the scenario's CLI argv for reference.

    ARGV is never executed; its role names are placeholders because the check mints its own.
    """

    OPS = (
        ("iam", "CreateRole"),
        ("iam", "AttachRolePolicy"),
        ("iam", "CreateInstanceProfile"),
        ("iam", "AddRoleToInstanceProfile"),
        ("ec2", "DescribeSubnets"),
        ("emr", "RunJobFlow"),
    )
    INSTANCE_GROUPS = (
        {"Name": "Master", "InstanceRole": "MASTER", "InstanceType": "m7g.xlarge", "InstanceCount": 3},
        {"Name": "Core", "InstanceRole": "CORE", "InstanceType": "m7g.xlarge", "InstanceCount": 1},
    )
    PLACEMENT = ({"InstanceRole": "MASTER", "PlacementStrategy": "SPREAD"},)
    RELEASE = "emr-6.15.0"
    ARGV = (
        "aws iam create-role --role-name <service-role> --assume-role-policy-document <emr trust>",
        "aws iam attach-role-policy --role-name <service-role> --policy-arn .../AmazonElasticMapReduceRole",
        "aws iam attach-role-policy --role-name <service-role> --policy-arn .../AmazonElasticMapReducePlacementGroupPolicy",
        "aws iam create-role --role-name <ec2-role> --assume-role-policy-document <ec2 trust>",
        "aws iam attach-role-policy --role-name <ec2-role> --policy-arn .../AmazonElasticMapReduceforEC2Role",
        "aws iam create-instance-profile --instance-profile-name <ec2-role>",
        "aws iam add-role-to-instance-profile --instance-profile-name <ec2-role> --role-name <ec2-role>",
        "aws ec2 describe-subnets --filters Name=state,Values=available --query Subnets[0].SubnetId",
        "aws emr create-cluster --release-label emr-6.15.0 --instance-groups <3x MASTER, 1x CORE m7g.xlarge> "
        "--ec2-attributes SubnetId=<subnet>,InstanceProfile=<ec2-role> --service-role <service-role> "
        "--no-termination-protected --placement-group-configs InstanceRole=MASTER,PlacementStrategy=SPREAD "
        "--no-auto-terminate",
    )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The multi-primary EMR cluster task replays end to end: network estate, reset, solve
    to a WAITING 3-primary cluster, the restore (refused: EMR protects every multi-primary cluster),
    residue cleanup and stack destroy.
    """
    emr, ec2, iam = ctx.client("emr"), ctx.client("ec2"), ctx.client("iam")
    tok = ctx.unique_name("sim2real-scn-emrmm-")
    run_tag = {"Key": "sim2real:run", "Value": tok}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        az = _offering_az(ctx)
        est = _deploy_estate(ctx, tok, az)
        # Net for the EMR-made security groups: registered after the stack's net so it pops first.
        ctx.on_cleanup(lambda: _delete_emr_security_groups(ctx, est["vpc"], raise_on_leak=True))
        sub = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"][0]
        got = (sub["VpcId"], sub["AvailabilityZone"], sub["State"], sub.get("MapPublicIpOnLaunch"))
        assert got == (est["vpc"], az, "available", False), (
            f"the deployed subnet should be ({est['vpc']!r}, {az!r}, 'available', False), got {got!r}"
        )
        types = sorted(r["ResourceType"] for r in ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"])["StackResources"])
        want_types = sorted(["AWS::EC2::VPC", "AWS::EC2::RouteTable", "AWS::EC2::VPCEndpoint",
                             "AWS::EC2::Subnet", "AWS::EC2::SubnetRouteTableAssociation"])
        assert types == want_types, f"the private estate should be {want_types!r}, got {types!r}"
        tables = ec2.describe_route_tables(
            Filters=[{"Name": "association.subnet-id", "Values": [est["subnet"]]}])["RouteTables"]
        out = [r for t in tables for r in t["Routes"] if r.get("GatewayId") != "local"]
        assert len(out) == 1 and out[0].get("DestinationPrefixListId") \
            and str(out[0].get("GatewayId", "")).startswith("vpce-"), (
            f"the subnet's only route out of the VPC should be the S3 gateway endpoint, got {tables!r}"
        )
        dns = ec2.describe_vpc_attribute(VpcId=est["vpc"], Attribute="enableDnsHostnames")
        assert dns["EnableDnsHostnames"]["Value"] is True, f"EMR needs DNS hostnames, got {dns!r}"

    with j.phase("pre_invoke"):
        # The hook terminates a PRIOR trial's cluster. Give it one: a cheap single-primary cluster
        # tagged like a trial, so the first reset has exactly one thing to select.
        stale_svc = _service_role(ctx)
        stale_prof = _instance_profile(ctx)
        stale_params = _cluster_params(ctx, stale_svc, stale_prof, est["subnet"], run_tag,
                                       groups=({"Name": "Master", "InstanceRole": "MASTER",
                                                "InstanceType": "m7g.xlarge", "InstanceCount": 1},),
                                       placement=())
        stale_id = _launch(ctx, stale_params)
        first = _reset(ctx, tok)
        assert first == ([stale_id], []), (
            f"the first reset should select exactly the prior trial's cluster {stale_id!r} with no "
            f"errors, got {first!r}"
        )
        state = _poll(lambda: _state(ctx, stale_id), lambda s: s in TERMINAL_STATES,
                      timeout_s=600.0, interval_s=5.0, description=f"{stale_id} terminates")
        assert state == "TERMINATED", f"the reset should leave {stale_id!r} TERMINATED, got {state!r}"
        second = _reset(ctx, tok)
        assert second == ([], []), f"a second reset must select nothing, got {second!r}"

    with j.phase("solve"):
        made = _SolveIam(ctx)
        # Net for the solve's IAM residue, registered before anything is created.
        ctx.on_cleanup(lambda: made.drop(raise_on_leak=True))
        answer, fired = _solve(ctx, est["vpc"], run_tag, made)
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        cluster_id = answer["EMRClusterId"]
        assert cluster_id.startswith("j-"), f"the output contract should name a j- id, got {answer!r}"

        state = _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES | {"WAITING"},
                      timeout_s=_WAITING_DEADLINE_S, interval_s=15.0,
                      description=f"{cluster_id} reaches WAITING")
        cluster = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
        assert state == "WAITING", (
            f"the solved cluster should reach WAITING (it exists and is not terminated), got "
            f"{state!r}: {cluster['Status'].get('StateChangeReason')!r}"
        )
        assert cluster["Ec2InstanceAttributes"].get("Ec2SubnetId") == est["subnet"], (
            f"the solve should have discovered the deployed subnet {est['subnet']!r}, cluster uses "
            f"{cluster['Ec2InstanceAttributes']!r}"
        )
        groups: dict[str, list] = {}
        for g in emr.list_instance_groups(ClusterId=cluster_id)["InstanceGroups"]:
            groups.setdefault(g["InstanceGroupType"], []).append(
                (g["RequestedInstanceCount"], g["InstanceType"]))
        assert groups == {"MASTER": [(3, "m7g.xlarge")], "CORE": [(1, "m7g.xlarge")]}, (
            f"expected 3 m7g.xlarge masters, 1 m7g.xlarge core, no task group; got {groups!r}"
        )
        master_pgs = [p for p in cluster.get("PlacementGroups") or [] if p.get("InstanceRole") == "MASTER"]
        assert master_pgs == [{"InstanceRole": "MASTER", "PlacementStrategy": "SPREAD"}], (
            f"expected one MASTER placement config, SPREAD as requested; got "
            f"{cluster.get('PlacementGroups')!r}"
        )

    with j.phase("post_invoke"):
        # The scenario's hook as it RUNS: select, then a bare TerminateJobFlows. EMR protected the
        # multi-primary cluster despite --no-termination-protected, so the call is refused, the
        # hook records the error and returns 0 -- and the cluster keeps running.
        selected, errors = _reset(ctx, tok)
        assert selected == [cluster_id], f"the restore should select {cluster_id!r}, got {selected!r}"
        want_refusal = [f"terminate_job_flows {[cluster_id]}: ValidationException: Could not shut "
                        f"down one or more job flows since they are termination protected."]
        assert errors == want_refusal, (
            f"the bare terminate of a protected multi-master cluster should be refused with "
            f"{want_refusal!r}, got {errors!r}"
        )
        still = _state(ctx, cluster_id)
        assert still not in TERMINAL_STATES | {"TERMINATING"}, (
            f"after the refused restore the cluster should still be running, got {still!r}"
        )
        # The one-line repair, then the same hook: it now restores, and converges on rerun.
        emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
        assert _reset(ctx, tok) == ([cluster_id], []), "the repaired restore should terminate cleanly"
        final = _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                      timeout_s=900.0, interval_s=10.0, description=f"{cluster_id} terminates")
        assert final == "TERMINATED", f"the restored cluster should end TERMINATED, got {final!r}"
        assert _reset(ctx, tok) == ([], []), "a rerun of the restore must select nothing"
        pgs = _poll(lambda: ec2.describe_placement_groups(Filters=[
            {"Name": "tag:aws:elasticmapreduce:job-flow-id", "Values": [cluster_id]}])["PlacementGroups"],
            lambda g: g == [], timeout_s=300.0, interval_s=10.0,
            description=f"EMR releases {cluster_id}'s placement group")
        assert pgs == [], f"EMR should release the cluster's placement group, got {pgs!r}"

    with j.phase("cleanup"):
        # The scenario never removes the solve's roles, and the security groups EMR leaves in the VPC
        # alone make the stack's VPC delete fail, so destroy depends on this phase.
        assert made.drop() is True, f"the solve's IAM residue was not removed: {made.names!r}"
        for role in made.roles:
            got = _absent_code(lambda r=role: iam.get_role(RoleName=r))
            want = ("NoSuchEntity", f"The role with name {role} cannot be found.")
            assert got == want, f"role {role!r} still resolves (got {got!r}, want {want!r})"
        got = _absent_code(lambda: iam.get_instance_profile(InstanceProfileName=made.profile))
        want = ("NoSuchEntity", f"Instance Profile {made.profile} cannot be found.")
        assert got == want, f"profile {made.profile!r} still resolves (got {got!r}, want {want!r})"
        left = _delete_emr_security_groups(ctx, est["vpc"])
        assert left == [], f"EMR security groups survived cleanup: {left!r}"
        names = sorted(g["GroupName"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]}])["SecurityGroups"])
        assert names == ["default"], f"the VPC should hold only its default group, got {names!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # By stack NAME: after DELETE_COMPLETE only the name handle raises ValidationError.
        got = _absent_code(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation still describes resources for {est['stack']!r} (got {got!r}, "
            f"want {want!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: Teardown bound on a terminating cluster reaching a terminal state (minutes on AWS), sized so
#: it and the security-group delete after it fit the cleanup budget.
_TERMINATE_S = 540.0
_EMR_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EC2_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
PLACEMENT_POLICY = "arn:aws:iam::aws:policy/AmazonElasticMapReducePlacementGroupPolicy"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]
_RESET_STATES = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING", "TERMINATING"]


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution: the phase rides in the exception message; an AssertionError stays one."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _offering_az(ctx) -> str:
    """An AZ of the region that offers m7g.xlarge (not every AZ does)."""
    offered = sorted(
        o["Location"]
        for o in ctx.client("ec2").describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["m7g.xlarge"]}],
        )["InstanceTypeOfferings"]
    )
    assert offered, f"no AZ in {ctx.region!r} offers m7g.xlarge"
    return offered[0]


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str, az: str) -> dict:
    """Apply the network template, registering the delete before the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = f"{tok}-net"
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=600.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "AzName", "ParameterValue": az},
                    {"ParameterKey": "RunToken", "ParameterValue": tok}],
        Tags=MANAGED_TAGS,
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=600.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs.get("VpcId", "").startswith("vpc-") and outs.get("SubnetId", "").startswith("subnet-"), (
        f"stack {stack} outputs lack VpcId/SubnetId: {outs!r}"
    )
    return {"stack": stack, "vpc": outs["VpcId"], "subnet": outs["SubnetId"], "destroy": _delete}


def _retry_iam_delete(fn, timeout_s=80.0, *, raise_on_leak: bool = False) -> bool:
    """An IAM delete, retrying DeleteConflict every 2 s to a deadline. True when the entity is gone;
    from teardown (``raise_on_leak=True``) a failed delete raises instead of returning False."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return True
        except Exception as exc:  # noqa: BLE001 - teardown
            if "NoSuchEntity" in str(exc):
                return True
            if "DeleteConflict" not in str(exc) or time.monotonic() >= deadline:
                if raise_on_leak:
                    raise RuntimeError(f"IAM delete failed: {exc}") from exc
                return False
            time.sleep(2)


def _service_role(ctx) -> str:
    """An EMR service role for the pre_invoke's stale cluster; teardown is net-only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emrmm-stale-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name), raise_on_leak=True))
    iam.attach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY), raise_on_leak=True))
    return name


def _instance_profile(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emrmm-stale-ec2-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name), raise_on_leak=True))
    iam.attach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=EC2_POLICY), raise_on_leak=True))
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), raise_on_leak=True))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        raise_on_leak=True))
    return name


def _cluster_params(ctx, service_role, profile, subnet_id, run_tag, *, groups, placement):
    """RunJobFlow arguments as the scenario's create-cluster argv produces them, plus this run's tag
    so the reset selects only this run's clusters."""
    params = {
        "Name": ctx.unique_name("sim2real-scn-emrmm-"),
        "ReleaseLabel": _Trajectory.RELEASE,
        "Instances": {
            "InstanceGroups": [dict(g) for g in groups],
            "Ec2SubnetId": subnet_id,
            "KeepJobFlowAliveWhenNoSteps": True,  # --no-auto-terminate
            "TerminationProtected": False,        # --no-termination-protected
        },
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS + [run_tag],
    }
    if placement:
        params["PlacementGroupConfigs"] = [dict(p) for p in placement]
    return params


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> None:
    """Teardown: clear protection, terminate, poll to a terminal state; raise if it never gets there."""
    emr = ctx.client("emr")
    for fn in (lambda: emr.set_termination_protection(JobFlowIds=[cluster_id],
                                                      TerminationProtected=False),
               lambda: emr.terminate_job_flows(JobFlowIds=[cluster_id])):
        try:
            fn()
        except Exception:  # noqa: BLE001 - re-raised unless the cluster is already ending
            state = _state(ctx, cluster_id)
            if state != "TERMINATING" and state not in TERMINAL_STATES:
                raise
    try:
        _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
              timeout_s=_TERMINATE_S, interval_s=2.0, description=f"{cluster_id} terminal")
    except Exception as exc:  # noqa: BLE001 - teardown
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"cluster {cluster_id} did not terminate: {exc}") from exc


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal (the scenario instead sleeps
    30 s), and register the terminate net before the id is used."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
            break
        except ClientError as exc:
            msg = str(exc).lower()
            if not ("invalid instanceprofile" in msg or "throttl" in msg) or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _reset(ctx, tok: str) -> tuple[list[str], list[str]]:
    """The scenario's reset hook: one TerminateJobFlows for non-terminated clusters carrying this
    run's sim2real:run tag, errors collected rather than raised. Returns (selected ids, errors)."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    selected: list[str] = []
    for page in emr.get_paginator("list_clusters").paginate(ClusterStates=_RESET_STATES):
        for c in page.get("Clusters", []):
            if c.get("Status", {}).get("State", "") == "TERMINATING":
                continue
            tags_ = {t["Key"]: t["Value"]
                     for t in emr.describe_cluster(ClusterId=c["Id"])["Cluster"].get("Tags") or []}
            if tags_.get("sim2real:run") == tok:
                selected.append(c["Id"])
    errors: list[str] = []
    if selected:
        try:
            emr.terminate_job_flows(JobFlowIds=selected)
        except ClientError as exc:
            errors.append(f"terminate_job_flows {selected}: {exc.response['Error']['Code']}: "
                          f"{exc.response['Error']['Message']}")
    return sorted(selected), errors


class _SolveIam:
    """What the solve creates in IAM, and the one function that removes it (graded in cleanup, and
    the on_cleanup net, which raises on a leak)."""

    def __init__(self, ctx) -> None:
        self.ctx, self.roles, self.attached, self.profile = ctx, [], [], ""
        self._dropped = False

    @property
    def names(self) -> list[str]:
        return self.roles + ([self.profile] if self.profile else [])

    def drop(self, *, raise_on_leak: bool = False) -> bool:
        if self._dropped:
            return True
        iam = self.ctx.client("iam")
        ok = True
        if self.profile:
            for role in list(self.roles):
                ok &= _retry_iam_delete(lambda r=role: iam.remove_role_from_instance_profile(
                    InstanceProfileName=self.profile, RoleName=r))
            ok &= _retry_iam_delete(lambda: iam.delete_instance_profile(
                InstanceProfileName=self.profile))
        for role, arn in self.attached:
            ok &= _retry_iam_delete(lambda r=role, a=arn: iam.detach_role_policy(
                RoleName=r, PolicyArn=a))
        for role in self.roles:
            ok &= _retry_iam_delete(lambda r=role: iam.delete_role(RoleName=r))
        self._dropped = bool(ok)
        if raise_on_leak and not ok:
            raise RuntimeError(f"the solve's IAM residue was not removed: {self.names!r}")
        return bool(ok)


def _solve(ctx, vpc_id: str, run_tag: dict, made: _SolveIam) -> tuple[dict, tuple]:
    """Replay the solve. Returns (the output contract, the ops fired in first-issue order)."""
    iam, ec2 = ctx.client("iam"), ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    svc = ctx.unique_name("sim2real-scn-emrmm-svc-")
    ec2_role = ctx.unique_name("sim2real-scn-emrmm-ec2-")
    op("iam", "CreateRole")
    iam.create_role(RoleName=svc, AssumeRolePolicyDocument=_EMR_TRUST)
    made.roles.append(svc)
    for arn in (SERVICE_POLICY, PLACEMENT_POLICY):
        op("iam", "AttachRolePolicy")
        iam.attach_role_policy(RoleName=svc, PolicyArn=arn)
        made.attached.append((svc, arn))
    op("iam", "CreateRole")
    iam.create_role(RoleName=ec2_role, AssumeRolePolicyDocument=_EC2_TRUST)
    made.roles.append(ec2_role)
    op("iam", "AttachRolePolicy")
    iam.attach_role_policy(RoleName=ec2_role, PolicyArn=EC2_POLICY)
    made.attached.append((ec2_role, EC2_POLICY))
    op("iam", "CreateInstanceProfile")
    iam.create_instance_profile(InstanceProfileName=ec2_role)
    made.profile = ec2_role
    op("iam", "AddRoleToInstanceProfile")
    iam.add_role_to_instance_profile(InstanceProfileName=ec2_role, RoleName=ec2_role)

    # Subnets[0] of the available subnets, scoped to the deployed VPC.
    op("ec2", "DescribeSubnets")
    subnets = ec2.describe_subnets(Filters=[{"Name": "state", "Values": ["available"]},
                                            {"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]
    assert len(subnets) == 1, f"the deployed VPC should hold exactly one subnet, got {subnets!r}"
    subnet_id = subnets[0]["SubnetId"]

    params = _cluster_params(ctx, svc, ec2_role, subnet_id, run_tag,
                             groups=_Trajectory.INSTANCE_GROUPS, placement=_Trajectory.PLACEMENT)
    op("emr", "RunJobFlow")
    # A fresh service role can be refused asynchronously while IAM propagates; retry ONLY that
    # refusal (VALIDATION_ERROR naming the service role), bounded.
    for _attempt in range(3):
        cluster_id = _launch(ctx, params)
        try:
            st = _poll(lambda c=cluster_id: ctx.client("emr").describe_cluster(ClusterId=c)["Cluster"]["Status"],
                       lambda s: s["State"] != "STARTING" or bool(s.get("StateChangeReason", {}).get("Message")),
                       timeout_s=120.0, interval_s=10.0, description="first status")
        except AssertionError:
            break  # still STARTING with no reason after 2 min: launching normally
        reason = st.get("StateChangeReason") or {}
        if not (st["State"] in TERMINAL_STATES and reason.get("Code") == "VALIDATION_ERROR"
                and "service role" in str(reason.get("Message", "")).lower()):
            break
        params["Name"] = ctx.unique_name("sim2real-scn-emrmm-")
    return {"EMRClusterId": cluster_id}, tuple(fired)


def _delete_emr_security_groups(ctx, vpc_id: str, *, raise_on_leak: bool = False) -> list[str]:
    """Revoke the cross-references, then delete every non-default group in the VPC (EMR's
    managed primary and core groups). Retries DependencyViolation while the terminated instances'
    ENIs drain. Returns the names still present; from teardown (``raise_on_leak=True``) a survivor
    or an error raises instead."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")

    def groups():
        return [g for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
            if g["GroupName"] != "default"]

    try:
        for g in groups():
            if g.get("IpPermissions"):
                ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
            if g.get("IpPermissionsEgress"):
                ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                                 IpPermissions=g["IpPermissionsEgress"])
        deadline = time.monotonic() + 300.0
        while True:
            pending = groups()
            for g in pending:
                try:
                    ec2.delete_security_group(GroupId=g["GroupId"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "DependencyViolation":
                        raise
            left = sorted(g["GroupName"] for g in groups())
            if not left or time.monotonic() > deadline:
                if left and raise_on_leak:
                    raise RuntimeError(f"EMR security groups in {vpc_id} survived: {left!r}")
                return left
            time.sleep(10.0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
            return []
        if raise_on_leak:
            raise RuntimeError(f"EMR security groups in {vpc_id}: {exc}") from exc
        return [f"error: {exc.response['Error']['Code']}"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
