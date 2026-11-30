"""start-session-unknown-document-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-unknown-document-rejected"
GROUP = "session-manager"
SERVICES = ["ssm"]

_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAG_KEY = "sim2real"
_TAG_VALUE = "start-session-unknown-document"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected StartSession to be refused, but it answered {result!r}")


def _assert_no_such_document(got: tuple[str, str], what: str) -> None:
    """InvalidDocument, with the message's fixed text around the document name it reports."""
    code, message = got
    assert code == "InvalidDocument", f"{what} answered code {code!r}, not InvalidDocument"
    assert message.startswith("Document with name ") and message.endswith(" does not exist."), (
        f"{what} answered message {message!r}, not 'Document with name <name> does not exist.'"
    )


def _wait_budget(ctx, wanted_s: float) -> float:
    """The wait the check can afford: ``wanted_s`` cut to the time left less a margin, or half."""
    left = ctx.time_left()
    return wanted_s if left is None else max(1.0, min(wanted_s, max(left - 90.0, left / 2)))


def _managed_instance(ctx) -> str:
    """Launch an instance with its own SSM instance profile and wait until it reports Online."""
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    tags_iam = [{"Key": _TAG_KEY, "Value": _TAG_VALUE}]

    role = ctx.unique_name("sim2real-behav-sud-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tags_iam)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY), "NoSuchEntity"))

    profile = ctx.unique_name("sim2real-behav-sud-prof-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=tags_iam)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role),
        "NoSuchEntity"))

    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance_tags = [{"ResourceType": "instance", "Tags": [
        {"Key": _TAG_KEY, "Value": _TAG_VALUE},
        {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-sud-")}]}]
    instance_id = None
    # A new instance profile can take a few seconds before EC2 accepts it.
    for attempt in range(8):
        try:
            instance_id = ec2.run_instances(
                ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                SubnetId=ctx.network().subnet_ids[0],
                IamInstanceProfile={"Name": profile},
                TagSpecifications=instance_tags,
                MetadataOptions={"HttpTokens": "required"},
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    def terminate(iid=instance_id) -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))

    wait_s = _wait_budget(ctx, 720.0)
    deadline = time.monotonic() + wait_s
    seen: list = []
    while time.monotonic() < deadline:
        seen = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if seen and seen[0].get("PingStatus") == "Online":
            return instance_id
        time.sleep(2)
    if wait_s < 720.0:
        raise TimeoutError(
            f"instance never reported Online to Systems Manager: {seen!r}"
            ": the run budget ended first; not graded"
        )
    raise AssertionError(f"instance never reported Online to Systems Manager: {seen!r}")


def _session_document(ctx) -> str:
    """A Standard_Stream session document owned by the check."""
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-sud-doc-")
    content = {"schemaVersion": "1.0", "description": "Shell session for one check",
               "sessionType": "Standard_Stream",
               "inputs": {"idleSessionTimeout": "20", "runAsEnabled": False}}
    ssm.create_document(Name=name, DocumentType="Session", DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    return name


def _open_session(ctx, instance_id: str, document: str) -> str:
    """StartSession with ``document``, waiting out the agent's channel still opening."""
    ssm = ctx.client("ssm")
    for attempt in range(10):
        try:
            session_id = ssm.start_session(Target=instance_id, DocumentName=document)["SessionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetNotConnected" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        ctx.on_cleanup(_teardown(
            lambda sid=session_id: ssm.terminate_session(SessionId=sid), "DoesNotExistException"))
        return session_id
    raise AssertionError("StartSession was never accepted")


def _active_sessions(ssm, instance_id: str) -> list[str]:
    sessions = ssm.describe_sessions(
        State="Active", Filters=[{"key": "Target", "value": instance_id}])["Sessions"]
    return sorted(s["SessionId"] for s in sessions)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """StartSession to a connected instance refuses a document name that resolves to nothing with
    InvalidDocument and opens no session, while the check's own session document is accepted and
    is refused the same way once it has been deleted.
    """
    ssm = ctx.client("ssm")
    instance_id = _managed_instance(ctx)
    document = _session_document(ctx)

    session_id = _open_session(ctx, instance_id, document)
    assert _active_sessions(ssm, instance_id) == [session_id], (
        f"the accepted session is not the one Active session: {_active_sessions(ssm, instance_id)!r}"
    )

    missing = ctx.unique_name("sim2real-behav-sud-none-")
    got = _refusal(lambda: ssm.start_session(Target=instance_id, DocumentName=missing))
    _assert_no_such_document(got, "StartSession naming a document that never existed")
    assert _active_sessions(ssm, instance_id) == [session_id], (
        f"a refused StartSession changed the Active sessions: {_active_sessions(ssm, instance_id)!r}"
    )

    ssm.delete_document(Name=document)
    # The delete is acknowledged before every read sees it; wait until DescribeDocument does.
    wait_s = _wait_budget(ctx, 120.0)
    deadline = time.monotonic() + wait_s
    while True:
        try:
            ssm.describe_document(Name=document)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidDocument":
                break
            raise
        if time.monotonic() >= deadline:
            if wait_s < 120.0:
                raise TimeoutError(
                    "DescribeDocument still answers for the deleted document"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError("DescribeDocument still answers for the deleted document")
        time.sleep(2)
    gone = _refusal(lambda: ssm.describe_document(Name=document))
    _assert_no_such_document(gone, "DescribeDocument after the delete")
    got = _refusal(lambda: ssm.start_session(Target=instance_id, DocumentName=document))
    _assert_no_such_document(got, "StartSession naming the deleted session document")
    assert _active_sessions(ssm, instance_id) == [session_id], (
        f"StartSession on the deleted document opened a session: "
        f"{_active_sessions(ssm, instance_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
