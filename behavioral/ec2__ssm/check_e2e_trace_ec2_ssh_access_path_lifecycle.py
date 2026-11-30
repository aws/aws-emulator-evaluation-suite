"""e2e-trace-ec2-ssh-access-path-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "e2e-trace-ec2-ssh-access-path-lifecycle"

#: Both `e2e` and `lifecycle` — the pair the check lint keys on — and the leading `deploy` token is what makes
#: the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["ec2", "ssm"]

#: The task's OWN shape, in phase order. Four, not seven, and every omission is a measured fact
#: rather than a shortcut: the task is read-only and has NEITHER a pre_invoke nor a post_invoke
#: reset, and it seeds nothing, so `setup` has no work. Declaring any of the three would assert
#: something the task never claims; the check lint fails
#: a phase whose hook does not exist, and the reasons are recorded in the report's
#: artifacts[].lifecycle.phases_omitted.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2-ssh-access" / "template.json"

#: SSM agent registration after the stack completes. Declared above 300 s so
#: `behavioral_validate._suite_has_slow_checks` lifts this suite's wrapper; there is no slow-check flag
#: and there must never be one again.
_SSM_ONLINE_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys the host and its two security groups, seeds the assets prefix, then traces SSH
    reachability and the SSM access chain with a fixed sequence of calls, empties the bucket, and
    destroys — each phase gated on the one before, so getting three of four right still fails.
    """
    assets = _Assets
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["instance"].startswith("i-"), (
            f"the stack must export an instance id; Outputs were {est['outputs']!r}"
        )
        assert est["ssh_command"].startswith("ssh -i "), (
            f"the stack must export the SshCommand the customer trusted; got "
            f"{est['ssh_command']!r}"
        )
        # The seed the carved-away UserData copies from, and the state that makes cleanup real.
        seeded = _seed(ctx, est["bucket"], assets.SAMPLE)
        assert seeded == sorted(assets.SAMPLE), (
            f"the deploy phase must seed every sample object; it uploaded {seeded!r}"
        )
        listed = _keys(ctx, est["bucket"], prefix=assets.PREFIX)
        assert listed == sorted(assets.SAMPLE), (
            f"the seeded prefix must list back exactly, recursing into the nested key; got {listed!r}"
        )
        one = next(iter(sorted(assets.SAMPLE)))
        body = ctx.client("s3").get_object(Bucket=est["bucket"], Key=one)["Body"].read()
        assert body == assets.SAMPLE[one], (
            f"the seeded bytes must round-trip; {one!r} came back as {body!r}"
        )
        _wait_online(ctx, est["instance"])

    with j.phase("solve"):
        answer, fired = _solve(ctx, est, trajectory)
        # The fixed trajectory is GRADED: this sequence was sufficient and nothing outside
        # it was needed. Recording the ops as they fire is what makes that falsifiable.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The three conjuncts of "SSH-reachable from the internet", each asserted separately so a
        # failure names WHICH one moved.
        assert answer["state"] == "running", (
            f"the host must be running, so the first conjunct holds and the verdict cannot be blamed "
            f"on it; got {answer['state']!r}"
        )
        assert answer["public_ip"], (
            f"the host must carry a public IP, so the second conjunct holds too — that is exactly why "
            f"the SshCommand export looks usable; got {answer['public_ip']!r}"
        )
        assert answer["igw_route"] is not None and answer["igw_route"].startswith("igw-"), (
            f"the subnet's route table must send 0.0.0.0/0 to an internet gateway, so routing is not "
            f"the blocker either; got {answer['igw_route']!r}"
        )
        assert answer["no_ingress_groups"] == 1, (
            f"exactly one attached group carries no ingress at all; the trajectory counted "
            f"{answer['no_ingress_groups']}"
        )
        assert answer["ssh_rule"] == (trajectory.SSH_PORT, trajectory.SSH_PORT,
                                      trajectory.VPC_CIDR), (
            f"the one ingress rule allows tcp/22 from the VPC CIDR {trajectory.VPC_CIDR!r} and "
            f"nothing else; the trajectory read {answer['ssh_rule']!r}"
        )
        assert answer["world_open_groups"] == [], (
            f"the THIRD conjunct is what fails: no attached group allows 22 from "
            f"{trajectory.WORLD_CIDR!r}, which is why the exported SshCommand is misleading; the "
            f"server-side filter matched {answer['world_open_groups']!r}"
        )
        assert answer["ssh_reachable"] is False, (
            f"the composed predicate must therefore select nothing; it returned "
            f"{answer['ssh_reachable']!r} over "
            f"{(answer['state'], answer['public_ip'], answer['world_open_groups'])!r}"
        )
        # ...and the "what actually works" half: a four-hop chain ending in a live agent.
        assert answer["profile_role"] == est["role"], (
            f"the instance profile must resolve to the stack's role {est['role']!r}; the trajectory "
            f"read {answer['profile_role']!r}"
        )
        assert trajectory.SSM_POLICY in answer["attached_policies"], (
            f"the role must carry {trajectory.SSM_POLICY!r}, which is what makes Session Manager "
            f"work with no ingress rule; it carries {answer['attached_policies']!r}"
        )
        assert answer["ping_status"] == "Online", (
            f"the SSM agent must report PingStatus Online — an instance provisioned but unreachable "
            f"over its own control channel is a FAILURE, not an environment limit; got "
            f"{answer['ping_status']!r}"
        )
        # The export names THIS host, so the misleading claim is attributable to the stack.
        assert answer["public_dns"] and answer["public_dns"] in est["ssh_command"], (
            f"the SshCommand Output must name the host's own public DNS name "
            f"({answer['public_dns']!r}); the export reads {est['ssh_command']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the assets bucket carries the default Delete policy, so an unemptied bucket
        # makes phase 4 DELETE_FAILED. Measured on the sibling rekognition stack in this run.
        assert est["empty"]() == 0, "cleanup left objects in the assets bucket"
        assert _keys(ctx, est["bucket"]) == [], (
            f"the bucket must list no keys after cleanup; it lists {_keys(ctx, est['bucket'])!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's: S3 puts no bound
        # on when a deleted bucket stops answering head_bucket, and a terminated instance keeps
        # describing for an hour, so asserting either would make a CORRECT teardown read as a failure.
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"expected {want!r}, got {err!r} — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# ----- estate/assets.py, inlined as `_Assets` (one self-contained file) -----
# What the UserData `aws s3 cp s3://<bucket>/sample ... --recursive` expects to find.
#
# The stack creates an assets bucket and its UserData
# copies the `sample/` prefix onto the host. Nothing in the stack ever PUTS those objects, so the
# bucket the stack deploys is empty and the copy is a
# no-op there.
#
# The lifecycle check seeds them in its `deploy` phase, for two reasons that are both load-bearing:
#
#   * it is the state the stack DESCRIBES, and the IAM role's s3:GetObject grant only means something
#     against an object that exists;
#   * it makes the `cleanup` phase real. The bucket is plain `DeletionPolicy: Delete`, so an
#     unemptied bucket makes `destroy` DELETE_FAILED — measured on the sibling rekognition stack, where
#     `delete_stack` returned "The bucket you tried to delete is not empty" and the identical delete
#     succeeded once the bucket was emptied.
#
# The contents are this file's own invention: the
# assertions are over the KEY SET and the round-tripped bytes, not over any particular text.


class _Assets:
    """estate/assets.py, inlined."""

    #: Keys under the prefix the UserData copies, and their exact bytes. The check asserts the listing
    #: equals this key set and that one body round-trips, so both halves are graded.
    SAMPLE = {
        "sample/README.txt": b"sim2real reference-architectures ec2 assets sample\n",
        "sample/config.json": b'{"stack": "ec2-instance", "purpose": "userdata s3 cp target"}\n',
        "sample/nested/notes.md": b"# notes\n\nA second level, so a prefix listing has to recurse.\n",
    }

    #: The prefix the UserData names. Kept separate so the listing assertion is about the PREFIX rather
    #: than about the whole bucket, which is what the copy command actually does.
    PREFIX = "sample/"


# ----- estate/trajectory.py, inlined as `_Trajectory` (one self-contained file) -----
# The FROZEN solve sequence for the SSH-access derivation.
#
# Synthesised once, verified against real AWS, then frozen. A live
# model synthesising calls at run time cannot be an oracle — it is non-deterministic, so nothing can be
# graded against it.
#
# Recorded as SDK operations rather than `aws` CLI argv: argv would freeze the
# toolchain too, because the same `aws ec2 describe-instances --query ...` emits different bytes across
# CLI versions and the expected outcome would move. The equivalent argv is kept below, executed by
# nobody.


class _Trajectory:
    """estate/trajectory.py, inlined."""

    #: Every SDK operation the trajectory issues, in first-issue order. The lifecycle check records each op
    #: as it fires and compares the recorded tuple against this one — the check lint: a frozen sequence that is
    #: imported and never read is decoration.
    #:
    #: Note what is NOT here. The CLI issues four `describe-instances` calls, one per --query,
    #: and four separate describe-security-groups calls: the SDK form collapses each family to one call
    #: because the response already carries every field, and the collapse is deliberate — a trajectory that
    #: re-reads the same resource four times freezes a CLI habit rather than the derivation.
    OPS = (
        ("ec2", "DescribeInstances"),
        ("ec2", "DescribeSecurityGroups"),
        ("ec2", "DescribeRouteTables"),
        ("iam", "GetInstanceProfile"),
        ("iam", "ListAttachedRolePolicies"),
        ("ssm", "DescribeInstanceInformation"),
    )

    #: The equivalent CLI argv; no step executes it.
    UPSTREAM_ARGV = (
        ("aws", "ec2", "describe-instances", "--instance-ids", "$INSTANCE_ID",
         "--query", "Reservations[0].Instances[0].PublicIpAddress"),
        ("aws", "ec2", "describe-instances", "--instance-ids", "$INSTANCE_ID",
         "--query", "Reservations[0].Instances[0].SubnetId"),
        ("aws", "ec2", "describe-instances", "--instance-ids", "$INSTANCE_ID",
         "--query", "Reservations[0].Instances[0].SecurityGroups[].GroupId"),
        ("aws", "ec2", "describe-instances", "--instance-ids", "$INSTANCE_ID",
         "--query", "Reservations[0].Instances[0].IamInstanceProfile.Arn"),
        ("aws", "ec2", "describe-security-groups", "--group-ids", "$SG_IDS",
         "--query", "SecurityGroups[?length(IpPermissions)==`0`].GroupName | [0]"),
        ("aws", "ec2", "describe-security-groups", "--group-ids", "$SG_IDS",
         "--query", "SecurityGroups[?length(IpPermissions)>`0`].IpPermissions[0].FromPort | [0]"),
        ("aws", "ec2", "describe-security-groups", "--group-ids", "$SG_IDS",
         "--query", "SecurityGroups[?length(IpPermissions)>`0`].IpPermissions[0].IpRanges[0].CidrIp | [0]"),
        ("aws", "ec2", "describe-route-tables",
         "--filters", "Name=association.subnet-id,Values=$SUBNET_ID",
         "--query", "RouteTables[0].Routes[?DestinationCidrBlock=='0.0.0.0/0'].GatewayId | [0]"),
        ("aws", "iam", "get-instance-profile", "--instance-profile-name", "$PROFILE_NAME",
         "--query", "InstanceProfile.Roles[0].RoleName"),
        ("aws", "iam", "list-attached-role-policies", "--role-name", "$ROLE_NAME",
         "--query", "AttachedPolicies[?PolicyName=='AmazonSSMManagedInstanceCore'].PolicyName | [0]"),
        ("aws", "ssm", "describe-instance-information",
         "--filters", "Key=InstanceIds,Values=$INSTANCE_ID",
         "--query", "InstanceInformationList[0].PingStatus"),
    )

    #: The managed policy the ground truth's "what actually works" verdict names.
    SSM_POLICY = "AmazonSSMManagedInstanceCore"

    #: The VPC CIDR the SSH rule is scoped to, and the CIDR it is NOT scoped to. Both are DECLARED values
    #: in the template; the check asserts the deployed rule names the first and not the second, which is
    #: the whole verdict.
    VPC_CIDR = "10.0.0.0/16"
    WORLD_CIDR = "0.0.0.0/0"
    SSH_PORT = 22


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE, not a wrapper frame: the runner keeps only the last few traceback entries. An
    AssertionError stays an AssertionError (those grade MISMATCH, everything else ERROR) and a
    non-assertion's original text is interpolated, because `looks_like_not_up` matches on the string."""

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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _usable_az(ctx, instance_type: str) -> str:
    """An AZ that is both 'available' AND offers the type the template launches.

    Both halves are load-bearing: describe_instance_type_offerings says nothing about zone state, and
    describe_availability_zones says nothing about instance types. An AZ name is a per-account alias for
    a different physical zone, so a literal would be a different zone in the next account.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ctx.region!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """PAGINATED: a bucket's full listing does not have to fit on page one."""
    from botocore.exceptions import ClientError

    keys: list[str] = []
    kwargs = {"Bucket": bucket}
    if prefix:
        kwargs["Prefix"] = prefix
    try:
        for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(**kwargs):
            keys.extend(o["Key"] for o in page.get("Contents") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return []
        raise
    return sorted(keys)


def _seed(ctx, bucket: str, sample: dict[str, bytes]) -> list[str]:
    s3 = ctx.client("s3")
    for key, body in sample.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)
    return sorted(sample)


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return the estate."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-ec2stack-")
    bucket = ctx.unique_name("sim2real-scn-assets-")
    state = {"deleted": None, "emptied": None}

    def _empty() -> int:
        """Paginated empty, idempotent by STATE. What the carved-away autoDeleteObjects would do."""
        if state["emptied"] is not None:
            return state["emptied"]
        from botocore.exceptions import ClientError

        s3 = ctx.client("s3")
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        except ClientError as exc:
            # NoSuchBucket is "nothing to empty": the net runs after phase 4 removed the bucket.
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                state["emptied"] = 0
                return 0
            raise
        state["emptied"] = len(_keys(ctx, bucket))
        return state["emptied"]

    def _empty_net() -> None:
        n = _empty()
        assert n == 0, f"could not empty {bucket!r}: {n} object(s) remained"

    def _delete() -> int:
        """Idempotent-once by STATE, so the net stays a real destroy for the check lint and for rule R."""
        if state["deleted"] is not None:
            return state["deleted"]
        _empty()  # a non-empty bucket makes the stack delete FAIL — measured, not assumed
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=900.0, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack!r} did not reach DELETE_COMPLETE"

    # Registered BEFORE the create, in the order LIFO must replay them: empty, then delete.
    ctx.on_cleanup(_delete_net)
    ctx.on_cleanup(_empty_net)
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "AssetsBucketName", "ParameterValue": bucket},
                    {"ParameterKey": "InstanceAz", "ParameterValue": _usable_az(ctx, "t3.micro")}])
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends the
    # whole budget hiding the status that explains a failure.
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=900.0, interval_s=10.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "bucket": outs.get("BucketName", ""),
            "instance": outs.get("InstanceId", ""), "role": outs.get("RoleName", ""),
            "profile": outs.get("InstanceProfileName", ""), "subnet": outs.get("SubnetId", ""),
            "ssh_command": outs.get("SshCommand", ""), "destroy": _delete, "empty": _empty}


def _wait_online(ctx, instance: str) -> None:
    """Poll the SSM inventory for the agent's PingStatus. An observable condition, never a sleep."""
    ssm = ctx.client("ssm")
    deadline = time.monotonic() + _SSM_ONLINE_DEADLINE_S
    last: list = []
    while time.monotonic() < deadline:
        last = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance]}])["InstanceInformationList"]
        if last and last[0]["PingStatus"] == "Online":
            return
        time.sleep(2)
    raise AssertionError(
        f"instance {instance!r} never reached PingStatus Online within {_SSM_ONLINE_DEADLINE_S}s — "
        f"provisioned but unconnectable is a FAILURE, not an environment limit. Last inventory: "
        f"{last!r}"
    )


def _solve(ctx, est: dict, trajectory) -> tuple[dict, tuple]:
    """Replay the fixed trajectory and return (what it derived, the ops it fired).

    Returned rather than asserted here so the comparison against `trajectory.OPS` is a graded assertion
    in `run()` — a helper-side assert cannot fail the check. The DERIVATION stays live: the predicate is
    evaluated in Python over what the calls returned, so a frozen verdict could not let the check pass
    against an emulator whose filters answer wrongly.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    op("ec2", "DescribeInstances")
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=[est["instance"]]):
        found.extend(i for r in page["Reservations"] for i in r["Instances"])
    assert len(found) == 1, f"describe_instances returned {len(found)} rows for {est['instance']!r}"
    inst = found[0]
    groups = sorted(g["GroupId"] for g in inst["SecurityGroups"])

    op("ec2", "DescribeSecurityGroups")
    described = []
    for page in ec2.get_paginator("describe_security_groups").paginate(GroupIds=groups):
        described.extend(page["SecurityGroups"])
    no_ingress = [g for g in described if g["IpPermissions"] == []]
    with_ingress = [g for g in described if g["IpPermissions"]]
    ssh_rule = None
    if len(with_ingress) == 1 and len(with_ingress[0]["IpPermissions"]) == 1:
        perm = with_ingress[0]["IpPermissions"][0]
        ranges = perm.get("IpRanges") or []
        if len(ranges) == 1:
            ssh_rule = (perm.get("FromPort"), perm.get("ToPort"), ranges[0]["CidrIp"])
    # The discriminating half, taken SERVER-SIDE over exactly the instance's own groups.
    world_open = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
            GroupIds=groups,
            Filters=[{"Name": "ip-permission.cidr", "Values": [trajectory.WORLD_CIDR]},
                     {"Name": "ip-permission.from-port", "Values": [str(trajectory.SSH_PORT)]}]):
        world_open.extend(g["GroupId"] for g in page["SecurityGroups"])

    op("ec2", "DescribeRouteTables")
    igw_route = None
    for page in ec2.get_paginator("describe_route_tables").paginate(
            Filters=[{"Name": "association.subnet-id", "Values": [inst["SubnetId"]]}]):
        for table in page["RouteTables"]:
            for route in table["Routes"]:
                if route.get("DestinationCidrBlock") == trajectory.WORLD_CIDR:
                    igw_route = route.get("GatewayId")

    profile_arn = (inst.get("IamInstanceProfile") or {}).get("Arn", "")
    op("iam", "GetInstanceProfile")
    roles = iam.get_instance_profile(
        InstanceProfileName=profile_arn.rsplit("/", 1)[-1])["InstanceProfile"]["Roles"]
    profile_role = roles[0]["RoleName"] if len(roles) == 1 else None

    op("iam", "ListAttachedRolePolicies")
    attached = sorted(p["PolicyName"] for p in iam.list_attached_role_policies(
        RoleName=profile_role)["AttachedPolicies"]) if profile_role else []

    op("ssm", "DescribeInstanceInformation")
    info = ctx.client("ssm").describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [est["instance"]]}])["InstanceInformationList"]
    ping = info[0]["PingStatus"] if info else None

    reachable = bool(inst["State"]["Name"] == "running" and inst.get("PublicIpAddress")
                     and set(world_open) & set(groups))
    return ({"state": inst["State"]["Name"], "public_ip": inst.get("PublicIpAddress"),
             "public_dns": inst.get("PublicDnsName"), "groups": groups,
             "no_ingress_groups": len(no_ingress), "ssh_rule": ssh_rule,
             "world_open_groups": sorted(world_open), "igw_route": igw_route,
             "profile_role": profile_role, "attached_policies": attached, "ping_status": ping,
             "ssh_reachable": reachable},
            tuple(fired))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
