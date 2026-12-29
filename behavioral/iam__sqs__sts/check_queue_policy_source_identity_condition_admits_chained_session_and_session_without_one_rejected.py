"""queue-policy-source-identity-condition-admits-chained-session-and-session-without-one-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-source-identity-condition-admits-chained-session-and-session-without-one-rejected"
GROUP = "source-identity"
SERVICES = ["iam", "sqs", "sts"]

_PROPAGATION_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 90.0))


def _assume(sts, role_arn: str, name: str, **extra) -> dict:
    """AssumeRole, retried only while new roles and grants are refused, at most ten attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=name, DurationSeconds=900,
                                   **extra)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _creds(assumed: dict) -> dict:
    c = assumed["Credentials"]
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _send(sqs, url: str, body: str):
    """SendMessage's MessageId, or the (code, message) that refused it."""
    try:
        return sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _denial(session_arn: str, queue_arn: str) -> tuple:
    """The refusal SQS gives a same-account session that no policy lets send to the queue."""
    return ("AccessDenied",
            f"User: {session_arn} is not authorized to perform: sqs:sendmessage on resource: "
            f"{queue_arn} because no identity-based policy allows the sqs:sendmessage action")


def _send_once_live(sqs, url: str, body: str, denied: tuple, budget_s: float, who: str) -> str:
    """SendMessage repeated while it gets ``denied``, the policy not yet in force; raises on timeout."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = _send(sqs, url, body)
        if isinstance(got, str):
            return got
        if got != denied or time.monotonic() >= end:
            raise AssertionError(f"{who}: SendMessage refused for {budget_s:.0f}s, last {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _drain(sqs, url: str, want: set, budget_s: float) -> set:
    """Receive and delete until every body in ``want`` has arrived; returns all distinct bodies."""
    end = time.monotonic() + budget_s
    got: set = set()
    while not want <= got:
        if time.monotonic() >= end:
            raise AssertionError(f"received {sorted(got)!r}, never {sorted(want - got)!r}")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                     VisibilityTimeout=60).get("Messages", []):
            got.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _set_policy(sqs, url: str, policy: str) -> None:
    """SetQueueAttributes, retried while SQS does not yet resolve a new role as a principal."""
    pause = 2.0
    for attempt in range(10):
        try:
            sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": policy})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAttributeValue" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _role(ctx, iam, name: str, trust: dict, inline: dict) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="session-use", PolicyDocument=json.dumps(inline))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="session-use"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A queue policy allowing a role only for one aws:SourceIdentity admits the session that set it
    and a chained session that inherited it, and refuses a session of that role without one.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"
    sender_name = ctx.unique_name("sim2real-xsvc-srcid-")
    sender_arn = f"arn:{partition}:iam::{ctx.account}:role/{sender_name}"
    source_identity = "auditor-" + ctx.unique_name("").strip("-")[-8:]

    launcher_name = ctx.unique_name("sim2real-xsvc-srcid-launch-")
    launcher_arn = _role(ctx, iam, launcher_name, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole"}]}, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
            "Resource": sender_arn}]})
    got_arn = _role(ctx, iam, sender_name, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": root},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"]}]}, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
            "Resource": sender_arn}]})
    assert got_arn == sender_arn, f"CreateRole returned {got_arn!r}, expected {sender_arn!r}"
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(launcher_name)}",
                        launcher_arn), f"CreateRole returned {launcher_arn!r} for {launcher_name!r}"

    queue_name = ctx.unique_name("sim2real-xsvc-srcidq-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}", (
        f"GetQueueAttributes returned QueueArn {queue_arn!r} for queue {queue_name!r}")

    launcher = _assume(sts, launcher_arn, "launcher")
    launcher_sts = ctx.client("sts", creds=_creds(launcher))
    marked = _assume(launcher_sts, sender_arn, "marked", SourceIdentity=source_identity)
    bare = _assume(launcher_sts, sender_arn, "unmarked")
    assert marked.get("SourceIdentity") == source_identity, (
        f"AssumeRole echoed SourceIdentity {marked.get('SourceIdentity')!r}, "
        f"expected {source_identity!r}")
    assert "SourceIdentity" not in bare, (
        f"a session assumed without SourceIdentity reported {bare.get('SourceIdentity')!r}")
    # The chained hop passes no SourceIdentity; the one its caller set carries over.
    chained = _assume(ctx.client("sts", creds=_creds(marked)), sender_arn, "chained")
    assert chained.get("SourceIdentity") == source_identity, (
        f"the chained session reported SourceIdentity {chained.get('SourceIdentity')!r}, "
        f"expected the inherited {source_identity!r}")

    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "SendOnlyWithSourceIdentity", "Effect": "Allow",
        "Principal": {"AWS": sender_arn}, "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"StringEquals": {"aws:SourceIdentity": source_identity}}}]})
    _set_policy(sqs, url, policy)

    budget = _budget(ctx, _PROPAGATION_S)
    _send_once_live(ctx.client("sqs", creds=_creds(marked)), url, "marked",
                    _denial(marked["AssumedRoleUser"]["Arn"], queue_arn), budget,
                    "the session that set the source identity")

    bare_arn = bare["AssumedRoleUser"]["Arn"]
    assert bare_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{sender_name}/unmarked", (
        f"AssumeRole returned session ARN {bare_arn!r}")
    refused = _send(ctx.client("sqs", creds=_creds(bare)), url, "unmarked")
    expected = _denial(bare_arn, queue_arn)
    assert refused == expected, (
        f"a session of the role with no source identity got {refused!r}; expected {expected!r}")

    _send_once_live(ctx.client("sqs", creds=_creds(chained)), url, "chained",
                    _denial(chained["AssumedRoleUser"]["Arn"], queue_arn), budget,
                    "the chained session that inherited the source identity")
    delivered = _drain(sqs, url, {"marked", "chained"}, budget)
    assert "unmarked" not in delivered, (
        f"the refused send was delivered anyway; the queue held {sorted(delivered)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
