"""agent-turn-needs-update-profile-with-agent-action."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-turn-needs-update-profile-with-agent-action"
GROUP = "auth"
SERVICES = ["healthlake"]

_QUESTION = {"Body": "List the FHIR resource types this mapping emits.", "Type": "normal"}
_MAPPING = {"Resources/Observation.vm": '{"resourceType": "Observation"}'}


def _denial(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails with what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was authorized instead of refused: {answer!r}")


def _until_authorized(fn):
    """Call ``fn`` until a fresh role's grant takes effect; only AccessDeniedException is retried."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _role_with(ctx, iam, action: str) -> tuple[str, str]:
    """A role this account may assume, allowed only ``action``; returns its name and ARN."""
    name = ctx.unique_name("sim2real-hlagauth-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _drop_role(role=name) -> None:
        for undo in (
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="only-one-action"),
            lambda: iam.delete_role(RoleName=role),
        ):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_drop_role)
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="only-one-action", PolicyDocument=json.dumps(grant))
    return name, arn


def _session(ctx, sts, arn: str, session: str):
    """A HealthLake client signing as ``session`` of the role ``arn``."""
    issued = _until_authorized(lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session))["Credentials"]
    return ctx.client(
        "healthlake",
        creds={
            "aws_access_key_id": issued["AccessKeyId"],
            "aws_secret_access_key": issued["SecretAccessKey"],
            "aws_session_token": issued["SessionToken"],
        },
    )


def _turn(client, profile_id: str) -> tuple[list[str], dict]:
    """One agent turn: every event kind in order and the EndOfOutputEvent payload."""
    kinds, end = [], {}
    for event in client.update_profile_with_agent(ProfileId=profile_id, InputMessage=_QUESTION)["AgentResponse"]:
        kind = next(iter(event))
        kinds.append(kind)
        if kind == "EndOfOutputEvent":
            end = event[kind]
    return kinds, end


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An agent turn is authorized by healthlake:UpdateProfileWithAgent alone: a role granted only
    that action completes the turn, and a role granted only GetDataTransformationProfile, which
    reads the same profile, is refused with AccessDeniedException.
    """
    healthlake = ctx.client("healthlake")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    profile_id = healthlake.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-hlagauth-"),
        Source={"ProfileMapping": {"ProfileMapping": _MAPPING}},
        Tags={"sim2real": CHECK},
    )["ProfileId"]

    def _drop_profile() -> None:
        try:
            healthlake.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_profile)

    _, agent_arn = _role_with(ctx, iam, "healthlake:UpdateProfileWithAgent")
    reader_role, reader_arn = _role_with(ctx, iam, "healthlake:GetDataTransformationProfile")
    agent = _session(ctx, sts, agent_arn, "agent-turn")
    reader = _session(ctx, sts, reader_arn, "profile-reader")

    kinds, end = _until_authorized(lambda: _turn(agent, profile_id))
    assert kinds and kinds[-1] == "EndOfOutputEvent", f"the granted role's turn did not end the stream: {kinds!r}"
    assert "ErrorEvent" not in kinds, f"the granted role's turn streamed an ErrorEvent: {kinds!r}"
    issued = end.get("ConversationId")
    assert isinstance(issued, str) and 1 <= len(issued) <= 36, (
        f"the granted role's turn issued ConversationId of shape {type(issued).__name__}"
    )

    # The reader's own grant is in effect before its agent turn is judged.
    read = _until_authorized(lambda: reader.get_data_transformation_profile(ProfileId=profile_id))
    assert read["ProfileId"] == profile_id, "the reader role read back a different profile"

    before = healthlake.get_data_transformation_profile(ProfileId=profile_id)
    code, message = _denial(lambda: _turn(reader, profile_id))
    assert code == "AccessDeniedException", f"the reader role's agent turn answered code {code!r}"
    partition = reader_arn.split(":")[1]
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{reader_role}/profile-reader"
    profile_arn = f"arn:{partition}:healthlake:{ctx.region}:{ctx.account}:dataTransformationProfile/{profile_id}"
    want = (
        f"User: {principal} is not authorized to perform: healthlake:UpdateProfileWithAgent on resource: "
        f"{profile_arn} because no identity-based policy allows the healthlake:UpdateProfileWithAgent action"
    )
    assert message == want, f"the reader role's agent turn answered message {message!r}, expected {want!r}"

    after = healthlake.get_data_transformation_profile(ProfileId=profile_id)
    assert after["ProfileMapping"] == before["ProfileMapping"], "the refused turn changed the profile's mapping"
    assert after["Version"] == before["Version"], (
        f"the refused turn moved the profile from version {before['Version']!r} to {after['Version']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
