"""ecsm-e2e-ec-secrets-manager-exit-code-error-lifecycle."""

from __future__ import annotations

import contextlib
import datetime
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-e2e-ec-secrets-manager-exit-code-error-lifecycle"

#: GROUP carries both `e2e` and `lifecycle`, and the leading `deploy` token requires the
#: deployments/ sibling template.
GROUP = "deploy-e2e-lifecycle"

#: cloudformation and sts are infrastructure of the replay, not the subject under diagnosis.
SERVICES = ["ec2", "iam", "kms", "secretsmanager"]

#: Four phases. `setup` is omitted: the template needs no pre-seeded state, CloudFormation alone
#: provisions everything the diagnosis reads. A literal tuple, never a dispatch table.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecsm-helper-instance-estate" / "template.json"

_STACK_DEADLINE_S = 900.0
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A stack's instance role can read Secrets Manager but holds no kms:Decrypt on the CMK;
    diagnosis re-derives the chain from live state and reproduces the KMS refusal as the instance;
    cleanup revokes and proves the session cut off; destroy leaves the CMK pending deletion."""
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    sm = ctx.client("secretsmanager")
    kms = ctx.client("kms")

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for out in ("InstanceId", "InstanceProfileArn", "SecretArn", "KmsKeyId", "KmsKeyArn"):
            assert est.get(out), f"the stack produced no {out} output: {est!r}"
        # GenerateSecretString merged the template with a generated key, under the CMK.
        value = json.loads(sm.get_secret_value(SecretId=est["SecretArn"])["SecretString"])
        assert sorted(value) == ["certificate", "password", "privateKey"], (
            f"the generated secret has keys {sorted(value)!r}")
        assert value["certificate"] == "placeholder-certificate-data", f"{value['certificate']!r}"
        assert len(value["password"]) == 32, (
            f"GenerateSecretString's default length is 32, got {len(value['password'])}")
        rotation = kms.get_key_rotation_status(KeyId=est["KmsKeyId"])
        assert rotation["KeyRotationEnabled"] is True, f"EnableKeyRotation: {rotation!r}"
        state = _instance(ctx, est["InstanceId"])["State"]["Name"]
        assert state in trajectory.LIVE_STATES, f"the instance reads {state!r}"

    made: dict = {}
    with j.phase("solve"):
        fired, answer = _solve(ctx, est["InstanceId"], made)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        assert answer["stack"] == est["stack"], (
            f"the instance's aws:cloudformation:stack-name tag reads {answer['stack']!r}, the "
            f"stack is {est['stack']!r}")
        assert answer["profile_arn"] == est["InstanceProfileArn"], (
            f"the instance carries profile {answer['profile_arn']!r}, the stack made "
            f"{est['InstanceProfileArn']!r}")
        assert answer["secret"] == est["SecretArn"], f"derived secret {answer['secret']!r}"
        # The secret's key, as DescribeSecret reports it, IS the stack's key.
        assert answer["secret_kms"] in (est["KmsKeyId"], est["KmsKeyArn"]), (
            f"DescribeSecret names key {answer['secret_kms']!r}; the stack's key is "
            f"{est['KmsKeyId']!r} / {est['KmsKeyArn']!r}")
        # Root cause: the role's policies grant the Secrets Manager read and nothing on KMS.
        assert answer["policies"] == [trajectory.POLICY_NAME], f"{answer['policies']!r}"
        assert answer["attached"] == [], f"attached managed policies {answer['attached']!r}"
        assert "secretsmanager:GetSecretValue" in answer["actions"], f"{answer['actions']!r}"
        kms_actions = [a for a in answer["actions"] if a.lower().startswith("kms:")]
        assert kms_actions == [], f"the role must carry no KMS action, has {kms_actions!r}"
        # The symptom, reproduced as the instance's identity: the read is refused by KMS while the
        # metadata read on the same session succeeds.
        assert answer["describe_as_role"] == "OK", f"{answer['describe_as_role']!r}"
        assert answer["refusal"][0] == "AccessDeniedException", f"{answer['refusal']!r}"
        assert answer["refusal"][1] == "Access to KMS is not allowed", (
            f"the refusal must attribute itself to KMS with the exact message "
            f"'Access to KMS is not allowed'; got {answer['refusal'][1]!r}")

    with j.phase("cleanup"):
        # What solve created is a live session as the instance role. Revoke it the way IAM's
        # "revoke active sessions" does — an inline Deny on sessions issued before now — prove it
        # is cut off, then drop the revocation so the role is back to exactly what the stack owns.
        role_sm = made["role_sm"]
        assert _revoke_sessions(ctx, answer["role"]) is True, "could not write the revocation"
        cut = _poll(lambda: _refusal_or_ok(
                        lambda: role_sm.describe_secret(SecretId=est["SecretArn"])),
                    lambda o: o[0] != "OK", timeout_s=120.0,
                    description="the revoked session losing DescribeSecret")
        expected_cut = (
            "AccessDeniedException",
            f"User: {answer['assumed_arn']} is not authorized to perform: "
            f"secretsmanager:DescribeSecret on resource: {est['SecretArn']} with an explicit "
            f"deny in an identity-based policy")
        assert cut == expected_cut, f"the revoked session reads {cut!r}, expected {expected_cut!r}"
        assert _unrevoke(ctx, answer["role"]) is True, "could not remove the revocation"
        left = ctx.client("iam").list_role_policies(RoleName=answer["role"])["PolicyNames"]
        assert left == [trajectory.POLICY_NAME], f"the role is left with {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by the stack NAME.
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        expected_absent = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert (code, message) == expected_absent, (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r}, "
            f"got {(code, message)!r}, expected {expected_absent!r}")
        key_state = kms.describe_key(KeyId=est["KmsKeyArn"])["KeyMetadata"]["KeyState"]
        assert key_state == "PendingDeletion", (
            f"deleting the stack must schedule its key for deletion, the key reads {key_state!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== inlined estate: trajectory =====
# The FROZEN diagnosis sequence for an instance role that can read Secrets Manager but holds no
# kms:Decrypt on the CMK wrapping the secret, as SDK operations. What is frozen is the CALL
# SEQUENCE; every value the diagnosis rests on is DERIVED at run time from live state.
class _Trajectory:
    """The trajectory, grouped under one name so the check reads `trajectory.<NAME>`."""

    #: Ordered, de-duplicated (service, operation) pairs the frozen diagnosis fires. The last
    #: three go beyond a read-only trace: they assume the instance's own identity and reproduce
    #: the refusal reading the secret.
    OPS = (
        ("ec2", "DescribeInstances"),
        ("iam", "GetInstanceProfile"),
        ("cloudformation", "DescribeStacks"),
        ("secretsmanager", "DescribeSecret"),
        ("iam", "ListRolePolicies"),
        ("iam", "GetRolePolicy"),
        ("iam", "ListAttachedRolePolicies"),
        ("sts", "AssumeRole"),
        ("secretsmanager", "GetSecretValue"),
    )
    POLICY_NAME = "HelperInstanceRoleDefaultPolicy"
    LIVE_STATES = ("pending", "running")


def _solve(ctx, instance_id: str, made: dict) -> tuple[tuple, dict]:
    """Replay the trajectory; return the ops it fired and what it derived."""
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    iam = ctx.client("iam")
    op("ec2", "DescribeInstances")
    inst = _instance(ctx, instance_id)
    tag_map = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    profile_arn = inst.get("IamInstanceProfile", {}).get("Arn", "")
    stack = tag_map.get("aws:cloudformation:stack-name", "")

    op("iam", "GetInstanceProfile")
    profile = iam.get_instance_profile(InstanceProfileName=profile_arn.rsplit("/", 1)[-1])
    roles = profile["InstanceProfile"]["Roles"]
    assert len(roles) == 1, f"the profile holds {len(roles)} roles: {roles!r}"
    role = roles[0]["RoleName"]

    op("cloudformation", "DescribeStacks")
    outs = {o["OutputKey"]: o["OutputValue"] for o in ctx.client("cloudformation").describe_stacks(
        StackName=stack)["Stacks"][0].get("Outputs", [])}
    secret = outs.get("SecretArn", "")

    op("secretsmanager", "DescribeSecret")
    secret_kms = ctx.client("secretsmanager").describe_secret(SecretId=secret).get("KmsKeyId", "")

    op("iam", "ListRolePolicies")
    names = iam.list_role_policies(RoleName=role)["PolicyNames"]
    actions: list[str] = []
    for name in names:
        op("iam", "GetRolePolicy")
        doc = iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]
        for st in doc["Statement"]:
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            actions.extend(acts)
    op("iam", "ListAttachedRolePolicies")
    attached = [p["PolicyArn"] for p in
                iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]]

    op("sts", "AssumeRole")
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    creds, assumed_arn = _assume(ctx, role_arn)
    role_sm = ctx.client("secretsmanager", creds=creds)
    made["role_sm"] = role_sm
    describe = _poll(lambda: _outcome(lambda: role_sm.describe_secret(SecretId=secret)),
                     lambda o: o == "OK", description="DescribeSecret as the instance role")
    op("secretsmanager", "GetSecretValue")
    try:
        role_sm.get_secret_value(SecretId=secret)
        refusal = ("OK", "")
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    return tuple(fired), {
        "stack": stack, "profile_arn": profile_arn, "role": role, "secret": secret,
        "secret_kms": secret_kms, "policies": names, "attached": attached,
        "actions": actions, "describe_as_role": describe, "refusal": refusal,
        "assumed_arn": assumed_arn,
    }


# ===== plumbing (self-contained) =====
_REVOKE = "AWSRevokeOlderSessions"


def _revoke_sessions(ctx, role: str) -> bool:
    """IAM's documented session revocation: Deny * to tokens issued before a cutoff.

    The cutoff is a few seconds AHEAD of now, rounded to the second: the session solve opened was
    issued well under a second ago, and a cutoff truncated to the current second can precede its
    TokenIssueTime, so DateLessThan would never match it (observed: the session kept working for
    the whole 120 s window)."""
    cutoff = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5)
    now = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    ctx.on_cleanup(lambda: _unrevoke(ctx, role))  # net, BEFORE the write it undoes
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName=_REVOKE, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
                       "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}}}]}))
    return True


def _unrevoke(ctx, role: str) -> bool:
    """Idempotent: a role that no longer has the policy, or no longer exists, is already done.
    A failed delete raises (RF-H3)."""
    try:
        ctx.client("iam").delete_role_policy(RoleName=role, PolicyName=_REVOKE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    return True


def _assume(ctx, role_arn: str) -> tuple[dict, str]:
    """Session credentials for ``role_arn`` and its AssumedRoleUser ARN, retrying only the
    propagation refusal, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + 90
    while True:
        try:
            resp = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-ecsm")
            c = resp["Credentials"]
            return ({"aws_access_key_id": c["AccessKeyId"],
                     "aws_secret_access_key": c["SecretAccessKey"],
                     "aws_session_token": c["SessionToken"]},
                    resp["AssumedRoleUser"]["Arn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _instance(ctx, instance_id: str) -> dict:
    res = ctx.client("ec2").describe_instances(InstanceIds=[instance_id])["Reservations"]
    assert len(res) == 1 and len(res[0]["Instances"]) == 1, f"DescribeInstances: {res!r}"
    return res[0]["Instances"][0]


def _subnet(ctx) -> str:
    """A subnet in the run's own network, in an AZ that offers t3.micro (derived, never hardcoded)."""
    net = ctx.network()
    offered = {o["Location"] for o in ctx.client("ec2").describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]},
                 {"Name": "location", "Values": net.availability_zones}])["InstanceTypeOfferings"]}
    zones = sorted(set(net.subnets) & offered)
    assert zones, f"no subnet in the run's network sits in an AZ offering t3.micro: {sorted(net.subnets)!r}"
    return net.subnets[zones[0]]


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


def _poll(probe, predicate, *, timeout_s=90.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _outcome(fn) -> str:
    """"OK" on success, else the AWS error code; callers compare it against an exact value."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _refusal_or_ok(fn) -> tuple[str, str]:
    """("OK", "") on success, else (code, message); callers compare the pair exactly."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "OK", ""


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Create the stack, registering the delete before the create so a failed create still tears
    down; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ecsm-e2e-")
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    subnet = _subnet(ctx)
    state = {"deleted": None}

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
        """Cleanup net: a failed delete raises so the runner records it (RF-H3)."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "SubnetId", "ParameterValue": subnet},
                    {"ParameterKey": "ImageId", "ParameterValue": image},
                    {"ParameterKey": "Marker", "ParameterValue": stack}],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                        "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete, **outs}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
