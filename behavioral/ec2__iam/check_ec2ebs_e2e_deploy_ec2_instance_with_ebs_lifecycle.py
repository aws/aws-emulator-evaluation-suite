"""ec2ebs-e2e-deploy-ec2-instance-with-ebs-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2ebs-e2e-deploy-ec2-instance-with-ebs-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation is exercised only as the deploy/destroy front-end, not as a subject service.
SERVICES = ["ec2", "iam"]

#: The six dependent phases, declared as a literal tuple rather than a dispatch table.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

#: Covers the stack round trip, an instance reaching `running`, a volume attach and a forced
#: detach + terminate.
_LIFECYCLE_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2-ebs-instance-estate" / "template.json"

_TYPE = "t3.micro"
_DEVICE = "/dev/sdf"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy, reset, solve, restore, clean and destroy an EC2 instance with a standing EBS volume.
    The instance launches with the role's instance profile and the volume attached; the reset
    force-detaches and terminates it, and destroy leaves the stack undescribable.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ebs-detaching-volume.html
    """
    traj = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        ec2, iam = ctx.client("ec2"), ctx.client("iam")
        missing = [k for k in ("vpc", "subnet", "sg", "volume", "role") if not est[k]]
        assert not missing, f"the stack produced no output for {missing!r}: {est!r}"
        subnet = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"][0]
        assert subnet["VpcId"] == est["vpc"], (
            f"subnet {est['subnet']!r} sits in {subnet['VpcId']!r}, not the stack's VPC {est['vpc']!r}"
        )
        assert subnet["AvailabilityZone"] == est["az"], (
            f"subnet {est['subnet']!r} is in {subnet['AvailabilityZone']!r}; the template pinned "
            f"{est['az']!r}"
        )
        sg = ec2.describe_security_groups(GroupIds=[est["sg"]])["SecurityGroups"][0]
        assert sg["VpcId"] == est["vpc"], (
            f"security group {est['sg']!r} belongs to {sg['VpcId']!r}, not {est['vpc']!r}"
        )
        vol = _volume(ec2, est["volume"])
        assert (vol["Size"], vol["VolumeType"], vol["AvailabilityZone"]) == (50, "gp3", est["az"]), (
            f"the standing volume is {(vol['Size'], vol['VolumeType'], vol['AvailabilityZone'])!r}, "
            f"expected (50, 'gp3', {est['az']!r}) -- the subnet's AZ, or no instance there can attach it"
        )
        # Compared against the template's own trust document so nothing hardcodes a principal.
        want_trust = json.loads(TEMPLATE.read_text())["Resources"]["PowerUserRole"]["Properties"][
            "AssumeRolePolicyDocument"]["Statement"][0]
        got_trust = iam.get_role(RoleName=est["role"])["Role"]["AssumeRolePolicyDocument"]
        got_stmt = got_trust["Statement"][0]
        assert (got_stmt["Effect"], got_stmt["Principal"], got_stmt["Action"]) == (
            want_trust["Effect"], want_trust["Principal"], want_trust["Action"]), (
            f"role {est['role']!r} trusts {got_stmt!r}; the template declared {want_trust!r}"
        )
        attached = sorted(p["PolicyName"] for p in iam.list_attached_role_policies(
            RoleName=est["role"])["AttachedPolicies"])
        assert attached == ["PowerUserAccess"], (
            f"role {est['role']!r} carries managed policies {attached!r}, expected ['PowerUserAccess']"
        )

    with j.phase("pre_invoke"):
        # On a fresh estate the volume has no attachment, so the reset must detach nothing,
        # terminate nothing and report no error -- and do so twice.
        first = _reset_data_plane(ctx, est["volume"])
        assert first == {"errors": [], "terminated": []}, (
            f"the reset on a fresh estate did work it had no reason to: {first!r}"
        )
        second = _reset_data_plane(ctx, est["volume"])
        assert second == first, f"the reset did not converge: first {first!r}, second {second!r}"
        vol = _volume(ec2, est["volume"])
        assert (vol["State"], vol["Attachments"]) == ("available", []), (
            f"after pre_invoke the volume is {vol['State']!r} with attachments "
            f"{vol['Attachments']!r}; the agent must start with it available"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The ops fired are compared against the expected sequence.
        assert fired == traj.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {traj.OPS!r}"
        )
        inst_id, key_name = answer["InstanceId"], answer["KeyName"]
        assert inst_id.startswith("i-") and key_name == answer["_key_requested"], (
            f"the agent-output contract is {answer!r}"
        )
        inst = _describe_instance(ec2, inst_id)
        assert inst is not None, f"describe_instances does not resolve the launched {inst_id!r}"
        assert (inst["State"]["Name"], inst["InstanceType"]) == ("running", _TYPE), (
            f"instance {inst_id} is {(inst['State']['Name'], inst['InstanceType'])!r}, expected "
            f"('running', {_TYPE!r})"
        )
        assert inst.get("KeyName") == key_name, (
            f"instance {inst_id} reports KeyName {inst.get('KeyName')!r}, the solve created {key_name!r}"
        )
        assert (inst.get("VpcId"), inst.get("SubnetId")) == (est["vpc"], est["subnet"]), (
            f"instance {inst_id} landed in {(inst.get('VpcId'), inst.get('SubnetId'))!r}, expected "
            f"{(est['vpc'], est['subnet'])!r}"
        )
        # The profile ARN on the instance must resolve, through IAM, to a profile holding the role;
        # the solve derives the profile name from the role.
        assert [g["GroupId"] for g in inst["SecurityGroups"]] == [est["sg"]], (
            f"instance {inst_id} carries groups {inst['SecurityGroups']!r}, expected only {est['sg']!r}"
        )
        prof_arn = (inst.get("IamInstanceProfile") or {}).get("Arn", "")
        assert prof_arn.split("/")[-1] == answer["_profile"], (
            f"instance {inst_id} reports profile {prof_arn!r}; the solve resolved "
            f"{answer['_profile']!r} from role {est['role']!r}"
        )
        roles = [r["RoleName"] for r in iam.get_instance_profile(
            InstanceProfileName=prof_arn.split("/")[-1])["InstanceProfile"]["Roles"]]
        assert roles == [est["role"]], (
            f"profile {prof_arn!r} holds roles {roles!r}, expected [{est['role']!r}]"
        )
        # AttachVolume answers `attaching`, a transient state, so poll to `attached`.
        vol = _poll_until(
            lambda: _volume(ec2, est["volume"]),
            lambda v: [a.get("State") for a in v["Attachments"]] == ["attached"],
            timeout_s=300.0, interval_s=3.0,
            description=f"volume {est['volume']} attached to {inst_id}")
        att = vol["Attachments"][0]
        assert (att["InstanceId"], att["Device"], vol["State"]) == (inst_id, _DEVICE, "in-use"), (
            f"the volume reports {(att['InstanceId'], att['Device'], vol['State'])!r}, expected "
            f"{(inst_id, _DEVICE, 'in-use')!r}"
        )
        by_filter = [v["VolumeId"] for v in ec2.describe_volumes(Filters=[
            {"Name": "attachment.instance-id", "Values": [inst_id]}])["Volumes"]]
        assert est["volume"] in by_filter, (
            f"the attachment.instance-id filter for {inst_id} returns {by_filter!r}, which omits the "
            f"attached {est['volume']!r}"
        )

    with j.phase("post_invoke"):
        # Force-detach, terminate exactly the instance the volume was attached to, and wait for the
        # volume to be free.
        restored = _reset_data_plane(ctx, est["volume"])
        assert restored == {"errors": [], "terminated": [inst_id]}, (
            f"the reset should have detached from and terminated only {inst_id!r}: {restored!r}"
        )
        vol = _poll_until(lambda: _volume(ec2, est["volume"]),
                          lambda v: (v["State"], v["Attachments"]) == ("available", []),
                          timeout_s=300.0, interval_s=3.0,
                          description=f"volume {est['volume']} available again")
        assert vol["State"] == "available", f"the volume is {vol['State']!r} after the restore"
        state = _poll_until(lambda: _state(ec2, inst_id), lambda s: s == "terminated",
                            timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=10.0,
                            description=f"instance {inst_id} terminated")
        assert state == "terminated", f"the reset left {inst_id!r} {state!r}"
        again = _reset_data_plane(ctx, est["volume"])
        assert again == {"errors": [], "terminated": []}, (
            f"a second reset after the restore must be a no-op, got {again!r}"
        )

    with j.phase("cleanup"):
        # The key pair is not stack-owned, so it is deleted here. The terminated instance's ENI
        # holds the subnet and the group, so its release is awaited before destroy.
        assert answer["_delete_key"]() is True, f"cleanup did not delete key pair {key_name!r}"
        code, code_msg = _absent(lambda: ec2.describe_key_pairs(KeyNames=[key_name]))
        assert code == "InvalidKeyPair.NotFound", (
            f"describe_key_pairs still resolves {key_name!r} after delete (got {code!r})"
        )
        want = f"The key pair '{key_name}' does not exist"
        assert code_msg == want, f"describing the deleted key pair said {code_msg!r}, expected {want!r}"
        enis = _poll_until(lambda: _enis_in(ec2, est["subnet"]), lambda e: e == [],
                           timeout_s=300.0, interval_s=5.0,
                           description=f"ENIs released in {est['subnet']}")
        assert enis == [], f"subnet {est['subnet']!r} still holds ENIs {enis!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted by stack NAME: the StackId ARN keeps describing DELETE_COMPLETE resources.
        code, code_msg = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r}) -- the delete did not release them"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert code_msg == want, (
            f"describing the deleted stack's resources said {code_msg!r}, expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the expected solve sequence =====
# Frozen as SDK operation names; the AMI, profile name and every id are resolved at run time.
class _Trajectory:
    #: First-issue order. DescribeInstances is the `aws ec2 wait instance-running` poll.
    OPS: tuple[tuple[str, str], ...] = (
        ("ec2", "DescribeImages"),
        ("ec2", "CreateKeyPair"),
        ("iam", "ListInstanceProfilesForRole"),
        ("ec2", "RunInstances"),
        ("ec2", "DescribeInstances"),
        ("ec2", "AttachVolume"),
    )

    #: Newest image matching this name filter, owner amazon.
    AMI_NAME_FILTER = "al2023-ami-2023*-x86_64"

    #: The equivalent AWS CLI calls, for reference only; never executed. The replay uses a unique
    #: key name and tags the instance at create.
    UPSTREAM_ARGV: tuple[tuple[str, ...], ...] = (
        ("aws", "ec2", "describe-images", "--owners", "amazon", "--filters",
         "Name=name,Values=al2023-ami-2023*-x86_64", "Name=state,Values=available",
         "--query", "sort_by(Images, &CreationDate)[-1].ImageId"),
        ("aws", "ec2", "create-key-pair", "--key-name", "<key>", "--query", "KeyMaterial"),
        ("aws", "iam", "list-instance-profiles-for-role", "--role-name", "<role>",
         "--query", "InstanceProfiles[0].InstanceProfileName"),
        ("aws", "ec2", "run-instances", "--image-id", "<ami>", "--instance-type", "t3.micro",
         "--key-name", "<key>", "--subnet-id", "<subnet>", "--security-group-ids", "<sg>",
         "--iam-instance-profile", "Name=<profile>"),
        ("aws", "ec2", "wait", "instance-running", "--instance-ids", "<instance>"),
        ("aws", "ec2", "attach-volume", "--volume-id", "<volume>", "--instance-id", "<instance>",
         "--device", "/dev/sdf"),
    )


def _solve(ctx, est: dict) -> tuple[dict, tuple]:
    """Replay the expected solve sequence; return (the solve output, the ops it fired)."""
    from botocore.exceptions import ClientError

    ec2, iam = ctx.client("ec2"), ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeImages")
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [_Trajectory.AMI_NAME_FILTER]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, f"no image matches {_Trajectory.AMI_NAME_FILTER!r} in {ctx.region}"
    ami = sorted(images, key=lambda i: i["CreationDate"])[-1]["ImageId"]

    key_name = ctx.unique_name("sim2real-ec2ebs-key-")
    key_state = {"deleted": False}

    def _delete_key() -> bool:
        if key_state["deleted"]:
            return True
        try:
            ec2.delete_key_pair(KeyName=key_name)
        except ClientError as exc:
            teardown_code = exc.response.get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidKeyPair.NotFound",):
                raise RuntimeError(f"key pair {key_name} delete raised {exc}") from exc
            return False
        key_state["deleted"] = True
        return True

    ctx.on_cleanup(_delete_key)  # BEFORE the create, so an abort mid-call still reaps it
    op("ec2", "CreateKeyPair")
    material = ec2.create_key_pair(KeyName=key_name, TagSpecifications=[
        {"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "compute-and-data"}]},
    ])["KeyMaterial"]
    assert material.startswith("-----BEGIN"), (
        f"CreateKeyPair must return the private key material, got {material[:24]!r}"
    )

    op("iam", "ListInstanceProfilesForRole")
    profiles = iam.list_instance_profiles_for_role(RoleName=est["role"])["InstanceProfiles"]
    assert len(profiles) == 1, (
        f"role {est['role']!r} resolves to {len(profiles)} instance profiles; the estate made one"
    )
    profile = profiles[0]["InstanceProfileName"]

    op("ec2", "RunInstances")
    inst_id = _run_instance(ctx, ec2, ami, key_name, profile, est)

    op("ec2", "DescribeInstances")
    _poll_until(lambda: _state(ec2, inst_id), lambda s: s == "running",
                timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=5.0,
                description=f"instance {inst_id} running")

    op("ec2", "AttachVolume")
    ec2.attach_volume(VolumeId=est["volume"], InstanceId=inst_id, Device=_DEVICE)

    return {"InstanceId": inst_id, "KeyName": key_name, "_key_requested": key_name,
            "_profile": profile, "_delete_key": _delete_key}, tuple(fired)


def _run_instance(ctx, ec2, ami: str, key_name: str, profile: str, est: dict) -> str:
    """RunInstances, retrying only the bounded fresh-profile refusal.
    A just-created instance profile can be refused (`InvalidParameterValue` naming
    iamInstanceProfile) for seconds even after CloudFormation reported it complete."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 120.0
    while True:
        try:
            resp = ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, KeyName=key_name,
                SubnetId=est["subnet"], SecurityGroupIds=[est["sg"]],
                IamInstanceProfile={"Name": profile},
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "Name", "Value": est["stack"]},
                    {"Key": "sim2real", "Value": "compute-and-data"}]}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValue" and "iamInstanceProfile" in err["Message"]
                    and time.monotonic() < deadline):
                time.sleep(5.0)
                continue
            raise
    inst_id = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_net(ctx, inst_id))
    return inst_id


def _reset_data_plane(ctx, volume_id: str) -> dict:
    """Force-detach the volume, terminate every instance it names and wait for `available`.
    Errors are returned, not raised: {"errors": [...], "terminated": [...]}."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    errors: list[str] = []
    try:
        vol = _volume(ec2, volume_id)
    except ClientError as exc:
        return {"errors": [f"describe_volumes {volume_id}: {exc}"], "terminated": []}
    instance_ids: list[str] = []
    for att in vol.get("Attachments", []):
        iid = att.get("InstanceId", "")
        if not iid:
            continue
        instance_ids.append(iid)
        if att.get("State") in ("attached", "attaching"):
            try:
                ec2.detach_volume(VolumeId=volume_id, InstanceId=iid, Force=True)
            except ClientError as exc:
                errors.append(f"detach_volume {volume_id} from {iid}: {exc}")
    if instance_ids:
        try:
            ec2.terminate_instances(InstanceIds=instance_ids)
        except ClientError as exc:
            errors.append(f"terminate_instances {instance_ids}: {exc}")
    if vol.get("Attachments"):
        _poll_until(lambda: _volume(ec2, volume_id)["State"], lambda s: s == "available",
                    timeout_s=300.0, interval_s=2.0, description=f"volume {volume_id} available")
    return {"errors": errors, "terminated": sorted(instance_ids)}


# ===== helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for a check that records one verdict.
    The phase name rides in the exception message; an AssertionError stays an AssertionError."""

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
        """Printed from on_cleanup, so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The code fn() raises; a success fails the check -- for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response.get("Error", {}).get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _volume(ec2, volume_id: str) -> dict:
    vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    assert len(vols) == 1, f"describe_volumes({volume_id!r}) returned {len(vols)} volumes"
    return vols[0]


def _describe_instance(ec2, inst: str) -> dict | None:
    from botocore.exceptions import ClientError

    try:
        r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return r[0]["Instances"][0] if r and r[0]["Instances"] else None


def _state(ec2, inst: str) -> str:
    """The instance's state, or "not-yet-visible" while a fresh RunInstances id is propagating."""
    i = _describe_instance(ec2, inst)
    return "not-yet-visible" if i is None else i["State"]["Name"]


def _enis_in(ec2, subnet: str) -> list[str]:
    return sorted(n["NetworkInterfaceId"] for page in
                  ec2.get_paginator("describe_network_interfaces").paginate(
                      Filters=[{"Name": "subnet-id", "Values": [subnet]}])
                  for n in page["NetworkInterfaces"])


def _terminate_net(ctx, inst: str) -> None:
    """The on_cleanup slot for the solve's instance: a failure raises."""
    ec2 = ctx.client("ec2")
    try:
        if _state(ec2, inst) != "terminated":
            ec2.terminate_instances(InstanceIds=[inst])
            _poll_until(lambda: _state(ec2, inst), lambda s: s == "terminated",
                        timeout_s=600.0, interval_s=10.0, description=f"instance {inst} terminated")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidInstanceID.NotFound",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(
                f"instance {inst} terminate raised {type(exc).__name__}: {exc}"
            ) from exc


def _usable_az(ec2, instance_type: str = _TYPE) -> str:
    """An AZ offering the instance type, derived at run time and passed to the stack."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the template, registering the delete BEFORE the create runs; return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ec2ebs-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by stack state, so a second call is a real no-op destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=900.0, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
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

    az = _usable_az(ec2)
    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "NameTag", "ParameterValue": stack},
                    {"ParameterKey": "SubnetAz", "ParameterValue": az}],
        Tags=[{"Key": "sim2real", "Value": "compute-and-data"}],
    )
    # Poll for ANY terminal state, then assert on success, so a rollback reports its status rather
    # than spinning the budget into a timeout.
    status = _poll_until(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete, "az": az,
            "vpc": outs.get("VpcId", ""), "subnet": outs.get("SubnetId", ""),
            "sg": outs.get("SecurityGroupId", ""), "volume": outs.get("EBSVolumeId", ""),
            "role": outs.get("IAMRoleName", "")}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
