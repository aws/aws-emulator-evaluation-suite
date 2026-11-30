"""session-token-of-a-deleted-user-against-resource-policies."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-token-of-a-deleted-user-against-resource-policies"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_WAIT_S = 120.0
_STREAK = 3
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_POLICY = "sim2real-behav-deluser-policy"

# Per phase and probe: "ok", or "denied" (AccessDenied with SQS's no-policy wording). Probes: the
# session's identity, SendMessage to the queue whose policy names the user ARN, and
# GetQueueAttributes, which only the user's own policy grants.
# A deleted identity's session credential, once the deletion reaches STS and the services.
_INVALID_TOKEN = ("InvalidClientTokenId", "The security token included in the request is invalid.")
_EXPECTED = {
    ("live", "identity"): "ok",
    ("live", "send_user_grant"): "ok",
    ("live", "read_identity_grant"): "ok",
    ("deleted", "identity"): "invalid-token",
    ("deleted", "send_user_grant"): "invalid-token",
    ("deleted", "read_identity_grant"): "invalid-token",
}
# The user grant's Principal once the user is gone: its unique id, not its ARN.
_EXPECTED_STORED = "unique-id"


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its IAM user is deleted, a GetSessionToken session's credential is refused as an invalid
    token by STS and SQS alike, even where a queue grant named the user, which reads back as the
    user's unique id.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids
    """
    account, region = ctx.account, ctx.region
    iam, sqs = ctx.client("iam"), ctx.client("sqs")

    queue_name = ctx.unique_name("sim2real-behav-deluser-")
    time.sleep(_PACE_S)  # pacing between mutating calls
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue_name}"

    user_name = ctx.unique_name("sim2real-behav-deluser-")
    time.sleep(_PACE_S)  # pacing between mutating calls
    user_arn = iam.create_user(UserName=user_name,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user_name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetSessionToken", "Resource": "*"},
        {"Effect": "Allow", "Action": "sqs:GetQueueAttributes", "Resource": queue_arn},
    ]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_user_policy(UserName=user_name, PolicyName=_POLICY),
                             "NoSuchEntity"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user_name, AccessKeyId=key_id), "NoSuchEntity"))
    long_term = {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}

    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": user_arn},
        "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    _put_queue_policy(ctx, sqs, url, doc)

    session = _session_token(ctx, long_term)
    sts_s, sqs_s = ctx.client("sts", creds=session), ctx.client("sqs", creds=session)
    probes = {
        "identity": lambda: sts_s.get_caller_identity(),
        "send_user_grant": lambda: _send(sqs_s, url),
        "read_identity_grant": lambda: sqs_s.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"]),
    }

    observed = {}
    for probe, fn in probes.items():
        observed[("live", probe)] = _until_ok(ctx, fn)

    # The user goes in the order IAM requires: its key, its policy, then the user itself.
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.delete_access_key(UserName=user_name, AccessKeyId=key_id)
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.delete_user_policy(UserName=user_name, PolicyName=_POLICY)
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.delete_user(UserName=user_name)
    _wait_streak(ctx, lambda: _user_gone(iam, user_name), "GetUser answering NoSuchEntity")
    # The deletion reaches the session once its credential is refused as invalid, if it is.
    observed[("deleted", "read_identity_grant")] = _until_refused(ctx, probes["read_identity_grant"])
    for probe, fn in probes.items():
        if probe != "read_identity_grant":
            observed[("deleted", probe)] = _outcome(ctx, fn, retry_fresh=False)

    policy = json.loads(sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["Policy"])["Attributes"]["Policy"])
    stored = _shape(policy["Statement"][0]["Principal"]["AWS"], user_arn)

    actions = {"send_user_grant": "sendmessage", "read_identity_grant": "getqueueattributes"}
    want = {}
    for (phase, probe), expected in _EXPECTED.items():
        if expected == "ok":
            want[(phase, probe)] = ("OK", None)
        elif expected == "invalid-token":
            want[(phase, probe)] = _INVALID_TOKEN
        else:
            want[(phase, probe)] = ("AccessDenied", _denied(user_arn, actions[probe], queue_arn))
    got = {k: observed.get(k) for k in want}
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    wrong = [f"{k}: got {got[k]!r}" for k in want if got[k] != want[k]]
    if stored != _EXPECTED_STORED:
        wrong.append(f"stored principals {stored!r}")
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


def _denied(caller: str, action: str, resource: str) -> str:
    """SQS's AccessDenied text when no policy allows the action for the caller."""
    return (f"User: {caller} is not authorized to perform: sqs:{action} on resource: {resource} "
            f"because no identity-based policy allows the sqs:{action} action")


def _shape(principal, user_arn: str) -> str:
    """A stored Principal by kind: the user ARN, a user's unique id, or something else."""
    if principal == user_arn:
        return "user-arn"
    if isinstance(principal, str) and re.fullmatch(r"AIDA[A-Z0-9]{16,}", principal):
        return "unique-id"
    return f"other:{type(principal).__name__}"


def _user_gone(iam, name: str) -> bool:
    try:
        iam.get_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return True
        raise
    return False


def _send(client, url: str):
    time.sleep(_PACE_S)  # pacing between mutating calls
    return client.send_message(QueueUrl=url, MessageBody="probe")


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn, retry_fresh: bool = True):
    """("OK", None) on success, else (code, message); with retry_fresh, propagating credentials
    are retried within a bound (not once the credential is known refused)."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if retry_fresh and err.get("Code") in _FRESH_CREDENTIAL_CODES and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))
        return "OK", None


def _until_ok(ctx, fn):
    """The outcome of fn once it succeeds, retrying AccessDenied while policies apply."""
    deadline = time.monotonic() + _limit(ctx, _WAIT_S)
    while True:
        got = _outcome(ctx, fn)
        if got[0] != "AccessDenied" or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _until_refused(ctx, fn, cap_s: float = 600.0):
    """fn's outcome once STS no longer honours the deleted identity's credential, polled with a
    backoff from 2 s for up to cap_s: how long the credential keeps working is observed, not
    assumed."""
    deadline = time.monotonic() + _limit(ctx, cap_s)
    delay = 2.0
    while True:
        got = _outcome(ctx, fn)
        if got[0] == _INVALID_TOKEN[0] or time.monotonic() >= deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _wait_streak(ctx, probe, what: str) -> None:
    """Return once probe() holds several times in a row; fail naming what never held."""
    deadline = time.monotonic() + _limit(ctx, _WAIT_S)
    run = 0
    while True:
        run = run + 1 if probe() else 0
        if run >= _STREAK:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not observed within {_WAIT_S}s")
        time.sleep(2)


def _session_token(ctx, long_term: dict) -> dict:
    """GetSessionToken credentials, retrying while the user's new key is not yet accepted."""
    sts = ctx.client("sts", creds=long_term)
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            c = sts.get_session_token(DurationSeconds=3600)["Credentials"]
            break
        except ClientError as exc:
            retry = exc.response["Error"]["Code"] in (*_FRESH_CREDENTIAL_CODES, "AccessDenied")
            if not retry or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _put_queue_policy(ctx, sqs, url, doc) -> None:
    """SetQueueAttributes(Policy), retrying only the refusal SQS gives while a principal the policy
    names has just been created and is not yet known to it (bounded)."""
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAttributeValue" or time.monotonic() >= deadline:
                raise
        time.sleep(_PACE_S)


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
