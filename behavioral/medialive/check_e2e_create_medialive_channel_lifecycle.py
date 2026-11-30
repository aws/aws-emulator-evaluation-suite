"""e2e-create-medialive-channel-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-create-medialive-channel-lifecycle"

#: `deploy-e2e-lifecycle`: the leading `deploy` pairs this with the deployments/ sibling template
#: and polices destroy-before-apply ordering; `e2e` and `lifecycle` mark deploy-through-destroy.
GROUP = "deploy-e2e-lifecycle"

#: medialive is the service under test. iam is a precondition the trajectory creates, and
#: cloudformation and s3 provision the deploy/destroy front end, not under test.
SERVICES = ["medialive"]

#: Five phases, deploy through destroy: nothing is seeded before deploy, nothing external runs
#: before solve, and the whole restore-and-release sequence (post_invoke, cleanup) is graded
#: in-check rather than assumed. A literal tuple entered through `with` blocks, never a dispatch
#: table.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "medialive-output-estate" / "template.json"

#: One bucket; CREATE_COMPLETE measured in well under a minute. Sized for a throttled shared account.
_STACK_DEADLINE_S = 600


class _Trajectory:
    """The FROZEN solve sequence, as SDK operations, plus the equivalent aws CLI argv.

    The same solve can be driven from the aws CLI. Freezing argv would also freeze
    the toolchain (the same `aws medialive create-channel` serialises differently across CLI
    versions), so the ops are frozen as SDK calls and the argv is kept for reference only,
    executed by nobody. Physical names are minted per run; the argv's are elided.
    """

    OPS = (
        ("iam", "CreateRole"),
        ("iam", "AttachRolePolicy"),
        ("iam", "GetRole"),
        ("medialive", "CreateInputSecurityGroup"),
        ("medialive", "CreateInput"),
        ("medialive", "CreateChannel"),
    )
    POLICIES = (
        "arn:aws:iam::aws:policy/AmazonS3FullAccess",
        "arn:aws:iam::aws:policy/CloudWatchLogsFullAccess",
    )
    WHITELIST = ("0.0.0.0/0",)
    STREAMS = ("live/stream1", "live/stream2")
    CHANNEL_CLASS = "STANDARD"
    ARGV = (
        "aws iam create-role --role-name $ROLE_NAME --assume-role-policy-document <medialive trust>",
        "aws iam attach-role-policy --role-name $ROLE_NAME --policy-arn <AmazonS3FullAccess>",
        "aws iam attach-role-policy --role-name $ROLE_NAME --policy-arn <CloudWatchLogsFullAccess>",
        "aws iam get-role --role-name $ROLE_NAME --query Role.Arn",
        "sleep 15",
        "aws medialive create-input-security-group --whitelist-rules [{Cidr: 0.0.0.0/0}]",
        "aws medialive create-input --name <name> --type RTMP_PUSH --destinations "
        "[{StreamName: live/stream1}, {StreamName: live/stream2}] --input-security-groups [$SG_ID]",
        "aws medialive create-channel --name <name> --role-arn $ROLE_ARN --channel-class STANDARD "
        "--input-attachments <one, InputSettings verbatim> --destinations "
        "<destination1: two s3:// URLs> --encoder-settings <verbatim>",
    )


@tags("axis:happy-path", "cap:c4", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Five phases, deploy through destroy, grade what no fixed wire transcript can: a frozen
    trajectory still builds a channel wired to the deployed estate, the restore step converges
    when run twice, and destroy releases exactly what deploy took.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer on this target, and this lifecycle's deploy and destroy "
        "phases are CloudFormation; the missing tool is cloudformation"
    )
    ml = ctx.client("medialive")
    iam = ctx.client("iam")
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket = est["bucket"]
        assert bucket == est["requested"], (
            f"the stack output names bucket {bucket!r}, the parameter asked for {est['requested']!r}"
        )
        listed = ctx.client("s3").list_objects_v2(Bucket=bucket).get("KeyCount")
        assert listed == 0, f"a freshly deployed output bucket holds {listed!r} objects"

    with j.phase("solve"):
        made: dict = {"role": None, "sg": None, "input": None, "channel": None}
        ctx.on_cleanup(lambda: _teardown_net(ctx, made))  # BEFORE anything is created
        fired = _solve(ctx, bucket, made, trajectory)
        # The frozen sequence is GRADED, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        channel_id, input_id, sg_id = made["channel"], made["input"], made["sg"]

        # Polled to the one terminal state a never-started channel reaches, rather than
        # accepting any describable state.
        desc = _settle(ctx, channel_id)
        assert desc["State"] == "IDLE", f"the solved channel settled in {desc['State']!r}"
        assert desc["Id"] == channel_id, f"DescribeChannel answered for {desc['Id']!r}"
        # Made exact: ONE attachment naming the solved input, ONE destination carrying the two
        # URLs into the deployed bucket.
        attached = [a["InputId"] for a in desc["InputAttachments"]]
        assert attached == [input_id], f"the channel attaches {attached!r}, expected [{input_id!r}]"
        urls = [s["Url"] for d in desc["Destinations"] for s in d["Settings"]]
        want = [f"s3://{bucket}/stream{i}/index" for i in (1, 2)]
        assert urls == want, f"the channel's destinations are {urls!r}, expected {want!r}"
        assert desc["RoleArn"] == made["role_arn"], (
            f"the channel runs as {desc['RoleArn']!r}, the trajectory's role is {made['role_arn']!r}"
        )
        policies = sorted(p["PolicyArn"] for p in
                          iam.list_attached_role_policies(RoleName=made["role"])["AttachedPolicies"])
        assert policies == sorted(trajectory.POLICIES), f"the role carries {policies!r}"
        inp = ml.describe_input(InputId=input_id)
        assert (inp["State"], inp["AttachedChannels"]) == ("ATTACHED", [channel_id]), (
            f"the solved input reads {inp['State']!r} attached to {inp['AttachedChannels']!r}"
        )
        group = ml.describe_input_security_group(InputSecurityGroupId=sg_id)
        assert (group["State"], group["Inputs"]) == ("IN_USE", [input_id]), (
            f"the solved group reads {group['State']!r} referenced by {group['Inputs']!r}"
        )

    with j.phase("post_invoke"):
        # The restore step: read the channel's inputs, stop it only if it runs, delete it, wait
        # for DELETED, delete each input. Run TWICE: a rerun is expected, and a restore that
        # errors on its second pass is a per-trial leak.
        first = _post_invoke(ctx, channel_id)
        assert first == {"inputs": [input_id], "stopped": False, "errors": []}, (
            f"the first post_invoke pass reported {first!r}"
        )
        second = _post_invoke(ctx, channel_id)
        assert second["errors"] == [], f"post_invoke did not converge on its second pass: {second!r}"
        assert ml.describe_channel(ChannelId=channel_id)["State"] == "DELETED", (
            "after post_invoke the channel does not describe as DELETED"
        )
        assert channel_id not in [c["Id"] for c in _all(ctx, "list_channels", "Channels")], (
            f"the deleted channel {channel_id!r} is still listed"
        )
        final_input = _poll(lambda: ml.describe_input(InputId=input_id),
                            lambda d: d["State"] != "DELETING", deadline_s=120,
                            what=f"input {input_id} deleted")
        assert final_input["State"] == "DELETED", f"the input settled in {final_input['State']!r}"
        # The restore deliberately stops there: the group and the role REMAIN. That is the
        # residue a later sweep has to reach, so assert it is present and released.
        group = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg_id),
                      lambda d: d["Inputs"] == [], deadline_s=120,
                      what=f"group {sg_id} released by its deleted input")
        assert group["State"] == "IDLE", f"post_invoke left the group {group['State']!r}"
        assert iam.get_role(RoleName=made["role"])["Role"]["Arn"] == made["role_arn"], (
            "post_invoke unexpectedly removed the role"
        )

    with j.phase("cleanup"):
        # Reaps the residue the restore step left (the group and the role). COSMETIC for
        # destroy: the bucket is empty.
        ml.delete_input_security_group(InputSecurityGroupId=sg_id)
        group = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg_id),
                      lambda d: d["State"] not in ("IDLE", "DELETING"), deadline_s=120,
                      what=f"group {sg_id} deleted")
        assert group["State"] == "DELETED", f"the swept group reads {group['State']!r}"
        assert sg_id not in [g["Id"] for g in
                             _all(ctx, "list_input_security_groups", "InputSecurityGroups")], (
            f"the swept group {sg_id!r} is still listed"
        )
        for arn in trajectory.POLICIES:
            iam.detach_role_policy(RoleName=made["role"], PolicyArn=arn)
        iam.delete_role(RoleName=made["role"])
        got = _absent_code(lambda: iam.get_role(RoleName=made["role"]))
        want = ("NoSuchEntity", f"The role with name {made['role']} cannot be found.")
        assert got == want, f"the swept role still resolves (got {got!r}, expected {want!r})"
        assert _keys(ctx, bucket) == 0, "the never-started channel wrote into the output bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, through the stack NAME (the StackId form keeps
        # describing DELETE_COMPLETE resources). Bucket absence is not promptly assertable.
        got = _absent_code(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {got!r}, expected {want!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, bucket: str, made: dict, trajectory) -> tuple:
    """Record each op the FIRST time it fires and return them."""
    iam = ctx.client("iam")
    ml = ctx.client("medialive")
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    role = ctx.unique_name("sim2real-ml-role-")
    op("iam", "CreateRole")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST))
    made["role"] = role
    for arn in trajectory.POLICIES:
        op("iam", "AttachRolePolicy")
        iam.attach_role_policy(RoleName=role, PolicyArn=arn)
    op("iam", "GetRole")
    made["role_arn"] = iam.get_role(RoleName=role)["Role"]["Arn"]

    op("medialive", "CreateInputSecurityGroup")
    made["sg"] = ml.create_input_security_group(
        WhitelistRules=[{"Cidr": c} for c in trajectory.WHITELIST])["SecurityGroup"]["Id"]
    op("medialive", "CreateInput")
    made["input"] = ml.create_input(
        Name=ctx.unique_name("sim2real-ml-in-"), Type="RTMP_PUSH",
        Destinations=[{"StreamName": s} for s in trajectory.STREAMS],
        InputSecurityGroups=[made["sg"]])["Input"]["Id"]

    # A bounded retry of the ONE fresh-role refusal, not a fixed `sleep 15`.
    kwargs = {
        "Name": ctx.unique_name("sim2real-ml-ch-"), "RoleArn": made["role_arn"],
        "ChannelClass": trajectory.CHANNEL_CLASS,
        "InputAttachments": [{"InputId": made["input"],
                              "InputAttachmentName": "sim2real-rtmp-attachment",
                              "InputSettings": json.loads(json.dumps(_INPUT_SETTINGS))}],
        "Destinations": _destinations(bucket, 2),
        "EncoderSettings": json.loads(json.dumps(_ENCODER_SETTINGS)),
    }
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        op("medialive", "CreateChannel")
        try:
            made["channel"] = ml.create_channel(**kwargs)["Channel"]["Id"]
            return tuple(fired)
        except ClientError as exc:
            paths = [v.get("ElementPath") for v in exc.response.get("ValidationErrors") or []]
            if (exc.response["Error"]["Code"] != "UnprocessableEntityException"
                    or paths != ["roleArn"] or time.monotonic() >= deadline):
                raise
        time.sleep(3)


def _post_invoke(ctx, channel_id: str) -> dict:
    """The post_invoke cleanup, as it RUNS: errors are collected, never raised."""
    ml = ctx.client("medialive")
    errors: list = []
    inputs: list = []
    stopped = False
    try:
        desc = ml.describe_channel(ChannelId=channel_id)
        inputs = [a["InputId"] for a in desc.get("InputAttachments") or [] if a.get("InputId")]
        if desc.get("State") in ("RUNNING", "STARTING"):
            # Never reached by this replay (the trajectory never starts the channel); kept so that
            # a started channel could not leak billing.
            ml.stop_channel(ChannelId=channel_id)
            stopped = True
            _poll(lambda: ml.describe_channel(ChannelId=channel_id)["State"],
                  lambda s: s not in ("RUNNING", "STARTING", "STOPPING"),
                  deadline_s=_CHANNEL_DEADLINE_S, what=f"channel {channel_id} stopped")
    except ClientError as exc:
        errors.append(f"describe: {exc.response['Error']['Code']}")
    try:
        ml.delete_channel(ChannelId=channel_id)
        _poll(lambda: ml.describe_channel(ChannelId=channel_id)["State"],
              lambda s: s == "DELETED", deadline_s=_CHANNEL_DEADLINE_S,
              what=f"channel {channel_id} DELETED")
    except ClientError as exc:
        errors.append(f"delete channel: {exc.response['Error']['Code']}")
    for input_id in inputs:
        try:
            ml.delete_input(InputId=input_id)
        except ClientError as exc:
            errors.append(f"delete input {input_id}: {exc.response['Error']['Code']}")
    return {"inputs": inputs, "stopped": stopped, "errors": errors}


def _teardown_net(ctx, made: dict) -> None:
    """The on_cleanup slot for phases 2-4: idempotent on an already-clean resource, raises on
    a real failure."""
    ml = ctx.client("medialive")
    iam = ctx.client("iam")
    if made.get("channel"):
        _delete_until_gone(f"channel {made['channel']}",
                           lambda: ml.delete_channel(ChannelId=made["channel"]),
                           lambda: ml.describe_channel(ChannelId=made["channel"]))
    if made.get("input"):
        _delete_until_gone(f"input {made['input']}",
                           lambda: ml.delete_input(InputId=made["input"]),
                           lambda: ml.describe_input(InputId=made["input"]))
    if made.get("sg"):
        _delete_until_gone(f"input security group {made['sg']}",
                           lambda: ml.delete_input_security_group(InputSecurityGroupId=made["sg"]),
                           lambda: ml.describe_input_security_group(InputSecurityGroupId=made["sg"]))
    if made.get("role"):
        try:
            for p in iam.list_attached_role_policies(RoleName=made["role"])["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=made["role"], PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=made["role"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The phase rides in the
    exception MESSAGE; an AssertionError stays an AssertionError (graded MISMATCH)."""

    def __init__(self, phases: tuple) -> None:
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


def _absent_code(fn) -> tuple[str, str]:
    """The (error code, message) fn() raises; a success fails the check — for an absence."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cloudformation_unavailable(ctx) -> bool:
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - the endpoint does not answer at all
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


def _keys(ctx, bucket: str) -> int:
    """Object versions and delete markers in the bucket; 0 once it is gone."""
    try:
        total = 0
        for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
            total += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return total
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; the delete is registered BEFORE the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ml-e2e-")
    bucket = ctx.unique_name("sim2real-ml-out-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(ctx, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       deadline_s=_STACK_DEADLINE_S, interval_s=5.0, what=f"stack {stack} deleted")
        state["deleted"] = 0 if status == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   deadline_s=_STACK_DEADLINE_S, interval_s=5.0,
                   what=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("OutputBucketName", ""), "requested": bucket,
            "destroy": _delete}


#: Every poll here is bounded. A MediaLive channel reaches IDLE in ~15-30 s and DELETED in ~5-15 s
#: (measured on real AWS); sized for a throttled shared account, never asserted as a duration.
_CHANNEL_DEADLINE_S = 420
#: A freshly created IAM role is refused by CreateChannel ("Make sure the role ... exists") for
#: ~5-10 s (measured: second attempt succeeded at +9 s). A fixed `sleep 15` only hides this.
_ROLE_DEADLINE_S = 180
_TEARDOWN_DEADLINE_S = 300

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _poll(probe, done, *, deadline_s, interval_s=2.0, what="condition"):
    """probe() until done(result); return the result, or fail naming the last observation."""
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last saw {last!r}")
        time.sleep(interval_s)


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED. Raises on a real failure; an on_cleanup net."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(3)
    while True:
        try:
            if describe()["State"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED")
        time.sleep(2)


def _destinations(bucket: str, n: int) -> list:
    return [{"Id": "destination1",
             "Settings": [{"Url": f"s3://{bucket}/stream{i + 1}/index"} for i in range(n)]}]


def _settle(ctx, channel_id: str) -> dict:
    """Poll the channel out of CREATING/UPDATING and return the settled describe."""
    ml = ctx.client("medialive")
    return _poll(lambda: ml.describe_channel(ChannelId=channel_id),
                 lambda d: d["State"] not in ("CREATING", "UPDATING"),
                 deadline_s=_CHANNEL_DEADLINE_S, what=f"channel {channel_id} settled")


def _all(ctx, op: str, key: str) -> list:
    """Every item of a paginated MediaLive List*. The account is shared; page one is not the answer."""
    out = []
    for page in ctx.client("medialive").get_paginator(op).paginate():
        out.extend(page.get(key) or [])
    return out


#: The input attachment settings and encoder settings the channel is created with,
#: as Python literals.
_INPUT_SETTINGS = {
    "SourceEndBehavior": "CONTINUE", "InputFilter": "AUTO", "FilterStrength": 1,
    "DeblockFilter": "DISABLED", "DenoiseFilter": "DISABLED", "AudioSelectors": [],
    "CaptionSelectors": [],
}
_ENCODER_SETTINGS = {
    "AudioDescriptions": [
        {
            "AudioSelectorName": "Default",
            "CodecSettings": {
                "AacSettings": {
                    "Bitrate": 192000,
                    "CodingMode": "CODING_MODE_2_0",
                    "InputType": "NORMAL",
                    "Profile": "LC",
                    "RateControlMode": "CBR",
                    "RawFormat": "NONE",
                    "SampleRate": 48000,
                    "Spec": "MPEG4"
                }
            },
            "Name": "audio_1"
        }
    ],
    "OutputGroups": [
        {
            "Name": "HLS_Group",
            "OutputGroupSettings": {
                "HlsGroupSettings": {
                    "Destination": {
                        "DestinationRefId": "destination1"
                    },
                    "HlsCdnSettings": {
                        "HlsBasicPutSettings": {
                            "ConnectionRetryInterval": 30,
                            "FilecacheDuration": 300,
                            "NumRetries": 5,
                            "RestartDelay": 15
                        }
                    },
                    "InputLossAction": "EMIT_OUTPUT",
                    "ManifestCompression": "NONE",
                    "ManifestDurationFormat": "FLOATING_POINT",
                    "Mode": "LIVE",
                    "OutputSelection": "MANIFESTS_AND_SEGMENTS",
                    "ProgramDateTime": "EXCLUDE",
                    "SegmentLength": 6,
                    "StreamInfResolution": "INCLUDE",
                    "TimedMetadataId3Frame": "PRIV",
                    "TimedMetadataId3Period": 10,
                    "TsFileMode": "SEGMENTED_FILES"
                }
            },
            "Outputs": [
                {
                    "AudioDescriptionNames": [
                        "audio_1"
                    ],
                    "OutputName": "output_1",
                    "OutputSettings": {
                        "HlsOutputSettings": {
                            "HlsSettings": {
                                "StandardHlsSettings": {
                                    "AudioRenditionSets": "program_audio",
                                    "M3u8Settings": {
                                        "AudioFramesPerPes": 4,
                                        "AudioPids": "492-498",
                                        "EcmPid": "8182",
                                        "PcrControl": "PCR_EVERY_PES_PACKET",
                                        "PmtPid": "480",
                                        "ProgramNum": 1,
                                        "Scte35Pid": "500",
                                        "Scte35Behavior": "NO_PASSTHROUGH",
                                        "TimedMetadataBehavior": "NO_PASSTHROUGH",
                                        "TimedMetadataPid": "502",
                                        "VideoPid": "481"
                                    }
                                }
                            },
                            "NameModifier": "_1"
                        }
                    },
                    "VideoDescriptionName": "video_1"
                }
            ]
        }
    ],
    "TimecodeConfig": {
        "Source": "EMBEDDED"
    },
    "VideoDescriptions": [
        {
            "CodecSettings": {
                "H264Settings": {
                    "AdaptiveQuantization": "HIGH",
                    "AfdSignaling": "NONE",
                    "Bitrate": 5000000,
                    "ColorMetadata": "INSERT",
                    "EntropyEncoding": "CABAC",
                    "FlickerAq": "ENABLED",
                    "FramerateControl": "INITIALIZE_FROM_SOURCE",
                    "GopBReference": "ENABLED",
                    "GopClosedCadence": 1,
                    "GopNumBFrames": 2,
                    "GopSize": 90,
                    "GopSizeUnits": "FRAMES",
                    "Level": "H264_LEVEL_AUTO",
                    "LookAheadRateControl": "HIGH",
                    "NumRefFrames": 1,
                    "ParControl": "INITIALIZE_FROM_SOURCE",
                    "Profile": "HIGH",
                    "RateControlMode": "CBR",
                    "ScanType": "PROGRESSIVE",
                    "SceneChangeDetect": "ENABLED",
                    "SpatialAq": "ENABLED",
                    "SubgopLength": "FIXED",
                    "Syntax": "DEFAULT",
                    "TemporalAq": "ENABLED",
                    "TimecodeInsertion": "DISABLED"
                }
            },
            "Height": 1080,
            "Name": "video_1",
            "RespondToAfd": "NONE",
            "ScalingBehavior": "DEFAULT",
            "Sharpness": 50,
            "Width": 1920
        }
    ]
}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
