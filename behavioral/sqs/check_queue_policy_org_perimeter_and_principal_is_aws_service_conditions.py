"""queue-policy-org-perimeter-and-principal-is-aws-service-conditions."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-org-perimeter-and-principal-is-aws-service-conditions"
GROUP = "overly-permissive"
SERVICES = ["sqs"]

SESSION = "sim2real-behav-orgperim"
_PACE_S = 2
_POLL_S = 180.0
_STREAK = 3
_PROPAGATION = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_SENTINELS = ("sqs:GetQueueAttributes", "sqs:ListQueueTags")
_FOREIGN_ORG = "o-aaaaaaaaaa"

# (variant, the Deny statement's condition on sqs:SendMessage, the role's expected outcome,
#  whether a topic delivery is published under it)
_VARIANTS = [
    ("same-org", {"StringNotEquals": {"aws:PrincipalOrgID": "${aws:ResourceOrgID}"}},
     "allowed", False),
    ("foreign-org", {"StringNotEquals": {"aws:PrincipalOrgID": _FOREIGN_ORG}}, "explicit", False),
    ("not-a-service", {"Bool": {"aws:PrincipalIsAWSService": "false"}}, "explicit", True),
]


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:eventing",
    "plane:control",
)
def run(ctx) -> None:
    """A queue policy Deny unless aws:PrincipalOrgID equals ${aws:ResourceOrgID} admits a role of
    the queue's own organization, one naming another org refuses it, and a Deny on
    aws:PrincipalIsAWSService false refuses the role but not an SNS delivery.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    account = ctx.account
    region = ctx.region
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")
    iam = ctx.client("iam")

    queue_name = ctx.unique_name("sim2real-behav-orgperim-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue_name}"

    time.sleep(_PACE_S)
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-behav-orgperim-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    time.sleep(_PACE_S)
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    time.sleep(_PACE_S)
    role_name = ctx.unique_name("sim2real-behav-orgperim-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    time.sleep(_PACE_S)
    identity = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", *_SENTINELS], "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="send", PolicyDocument=json.dumps(identity))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send"),
                             "NoSuchEntity"))
    session_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION}"

    # The topic's delivery is allowed by a service-principal statement pinned to this topic.
    allow_topic = {"Sid": "TopicDelivery", "Effect": "Allow",
                   "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage",
                   "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}

    caller = None
    expected_bodies = set()
    observed = {}
    for i, (variant, condition, expected, via_topic) in enumerate(_VARIANTS):
        on, off = _SENTINELS[i % 2], _SENTINELS[(i + 1) % 2]
        policy = {"Version": "2012-10-17", "Statement": [
            allow_topic,
            {"Sid": "DenySend", "Effect": "Deny", "Principal": "*", "Action": "sqs:SendMessage",
             "Resource": queue_arn, "Condition": condition},
            # Marks this version: the role is refused `on` and allowed `off` once it is in force.
            {"Sid": "Marker", "Effect": "Deny", "Principal": "*", "Action": on,
             "Resource": queue_arn},
        ]}
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
        except ClientError as exc:
            # A policy SQS refuses is the variant's answer; the previous version stays in force.
            err = exc.response.get("Error", {})
            observed[variant] = ("SetQueueAttributes", err.get("Code"), _plain(err.get("Message", "")))
            continue
        if caller is None:
            caller = ctx.client("sqs", creds=_assume(ctx, role_arn))
        _await_version(ctx, caller, url, on, off)

        body = f"direct send under {variant}"
        send = lambda b=body, c=caller: c.send_message(QueueUrl=url, MessageBody=b)  # noqa: E731
        probe = _until_allowed if expected == "allowed" else _outcome
        observed[variant] = _code(probe(ctx, send))
        if observed[variant] == ("OK", None):
            expected_bodies.add(body)
        if via_topic:
            note = f"topic delivery under {variant}"
            time.sleep(_PACE_S)
            sns.publish(TopicArn=topic_arn, Message=note)
            expected_bodies.add(note)

    wrong = []
    for variant, _, expected, _ in _VARIANTS:
        if expected == "allowed":
            want = ("OK", None)
        elif expected == "refused":
            want = ("SetQueueAttributes", "InvalidAttributeValue", "Invalid value for the parameter Policy.")
        else:
            want = ("AccessDenied",
                    f"User: {session_arn} is not authorized to perform: sqs:sendmessage on "
                    f"resource: {queue_arn} with an explicit deny in a resource-based policy")
        if observed[variant] != want:
            got = repr(observed[variant]).replace(session_arn, "<session>").replace(queue_arn, "<queue>")
            wrong.append(f"{variant}: got {got}")
    # Only the mismatches, with the ARNs abbreviated, so every one fits the report.
    assert not wrong, "; ".join(wrong)

    # Read back at the destination: the allowed direct send and the topic delivery arrived, and
    # no refused send did.
    received = _drain_until(ctx, sqs, url, expected_bodies)
    assert received == expected_bodies, (
        f"the queue must hold exactly {sorted(expected_bodies)!r}, received {sorted(received)!r}"
    )


def _code(got):
    """A successful send's MessageId is not graded."""
    return ("OK", None) if got[0] == "OK" else got


def _drain_until(ctx, sqs, url, expected):
    """Receive until the expected bodies are in, then for a further 10 s, so a refused send that
    arrived anyway is caught. A long visibility timeout hands each message out once."""
    seen = set()
    deadline = time.monotonic() + _budget(ctx, _POLL_S)
    settle = None
    while True:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=1, VisibilityTimeout=600,
                                     ).get("Messages", []):
            seen.add(m["Body"])
        if settle is None and expected <= seen:
            settle = time.monotonic() + 10.0
        if settle is not None and time.monotonic() >= settle:
            return seen
        if time.monotonic() >= deadline:
            return seen


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _out_of_time(ctx):
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _outcome(ctx, fn):
    """("OK", result) or (code, message); only a fresh credential's codes are retried."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _PROPAGATION and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))


def _until_allowed(ctx, fn, cap_s=60.0):
    """_outcome(fn), retried on AccessDenied every 2 s until it succeeds or cap_s passes."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        got = _outcome(ctx, fn)
        if got[0] != "AccessDenied" or time.monotonic() >= deadline:
            if got[0] == "AccessDenied" and _out_of_time(ctx):
                raise TimeoutError("an allowed send: the run budget ended first; not graded")
            return got
        time.sleep(2)


def _await_version(ctx, client, url, on, off):
    """Wait until the new queue policy answers: `on` refused and `off` allowed, several times in a
    row. The marker actions are reads no asserted outcome depends on."""
    calls = {
        "sqs:GetQueueAttributes": lambda: client.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"]),
        "sqs:ListQueueTags": lambda: client.list_queue_tags(QueueUrl=url),
    }
    deadline = time.monotonic() + _budget(ctx, _POLL_S)
    streak, last = 0, None
    while True:
        last = (_outcome(ctx, calls[on])[0], _outcome(ctx, calls[off])[0])
        streak = streak + 1 if last == ("AccessDenied", "OK") else 0
        if streak >= _STREAK:
            return
        if time.monotonic() >= deadline:
            if _out_of_time(ctx):
                raise TimeoutError("queue policy version: the run budget ended first; not graded")
            raise AssertionError(f"the queue policy refusing {on} not in force within {_POLL_S}s; "
                                 f"last ({on}, {off}) outcomes {last!r}")
        time.sleep(2)


def _assume(ctx, role_arn):
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
