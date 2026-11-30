"""start-session-command-document-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-command-document-rejected"
GROUP = "session-manager"
SERVICES = ["ssm"]

_MANAGED_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_OWNER_TAG = {"Key": "sim2real", "Value": "start-session-command-document"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The code and message of the refusal ``fn`` meets; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by the time left less a teardown margin, never under half of it."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, max(left - 90.0, left / 2)))


def _online_instance(ctx) -> str:
    """An instance with its own Systems Manager role, once its agent reports Online."""
    iam, ec2, ssm = ctx.client("iam"), ctx.client("ec2"), ctx.client("ssm")

    role_name = ctx.unique_name("sim2real-behav-scd-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ec2.amazonaws.com"}}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume),
                    Tags=[_OWNER_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_MANAGED_CORE)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_MANAGED_CORE),
        "NoSuchEntity"))

    profile_name = ctx.unique_name("sim2real-behav-scd-prof-")
    iam.create_instance_profile(InstanceProfileName=profile_name, Tags=[_OWNER_TAG])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile_name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile_name, RoleName=role_name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=profile_name, RoleName=role_name),
        "NoSuchEntity"))

    ami = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    launched = None
    # EC2 can reject an instance profile created moments ago until IAM has propagated it.
    for attempt in range(8):
        try:
            launched = ec2.run_instances(
                ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                SubnetId=ctx.network().subnet_ids[0],
                IamInstanceProfile={"Name": profile_name},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    _OWNER_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-scd-")}]}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    def _terminate(iid=launched) -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))

    wait_s = _budget(ctx, 720.0)
    stop_at = time.monotonic() + wait_s
    info: list = []
    while time.monotonic() < stop_at:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [launched]}])["InstanceInformationList"]
        if info and info[0].get("PingStatus") == "Online":
            return launched
        time.sleep(2)
    if wait_s < 720.0:
        raise TimeoutError(
            f"the instance did not come Online in Systems Manager: {info!r}"
            ": the run budget ended first; not graded"
        )
    raise AssertionError(f"the instance did not come Online in Systems Manager: {info!r}")


def _own_document(ctx, doc_type: str, content: dict) -> str:
    """Create a document of ``doc_type`` the check owns and register its delete."""
    ssm = ctx.client("ssm")
    name = ctx.unique_name(f"sim2real-behav-scd-{doc_type.lower()}-")
    ssm.create_document(Name=name, DocumentType=doc_type, DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=[_OWNER_TAG])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    return name


def _accepted_session(ctx, target: str, document: str) -> str:
    """Open a session, retrying only while the agent's control channel is not yet connected."""
    ssm = ctx.client("ssm")
    for attempt in range(10):
        try:
            sid = ssm.start_session(Target=target, DocumentName=document)["SessionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetNotConnected" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        ctx.on_cleanup(_teardown(
            lambda s=sid: ssm.terminate_session(SessionId=s), "DoesNotExistException"))
        return sid
    raise AssertionError("no StartSession attempt was accepted")


def _open_on(ssm, target: str) -> list[str]:
    listed = ssm.describe_sessions(
        State="Active", Filters=[{"key": "Target", "value": target}])["Sessions"]
    return sorted(s["SessionId"] for s in listed)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """StartSession refuses an existing document of type Command and opens no session, while a
    Session document on the same connected instance is accepted.
    """
    ssm = ctx.client("ssm")
    target = _online_instance(ctx)
    session_doc = _own_document(ctx, "Session", {
        "schemaVersion": "1.0", "description": "Interactive shell for one check",
        "sessionType": "Standard_Stream", "inputs": {"idleSessionTimeout": "20"}})
    command_doc = _own_document(ctx, "Command", {
        "schemaVersion": "2.2", "description": "Prints one line",
        "mainSteps": [{"action": "aws:runShellScript", "name": "printLine",
                       "inputs": {"runCommand": ["echo ready"]}}]})

    described = ssm.describe_document(Name=command_doc)["Document"]
    assert (described["DocumentType"], described["Status"]) == ("Command", "Active"), (
        f"the command document is not an Active Command document: {described!r}"
    )

    opened = _accepted_session(ctx, target, session_doc)
    assert _open_on(ssm, target) == [opened], (
        f"Active sessions after the accepted StartSession: {_open_on(ssm, target)!r}"
    )

    got = _refused(lambda: ssm.start_session(Target=target, DocumentName=command_doc))
    unsupported = (
        "Document type: 'Command' is not supported. Only type: 'Session' is supported for "
        "session manager."
    )
    assert got == ("InvalidDocument", unsupported), (
        f"StartSession naming a Command document answered {got!r}"
    )
    assert _open_on(ssm, target) == [opened], (
        f"the refused StartSession changed the Active sessions: {_open_on(ssm, target)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
