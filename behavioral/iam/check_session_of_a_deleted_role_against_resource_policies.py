"""session-of-a-deleted-role-against-resource-policies."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-of-a-deleted-role-against-resource-policies"
GROUP = "overly-permissive"
SERVICES = ["iam"]

OLD_SESSION = "sim2real-behav-old"
NEW_SESSION = "sim2real-behav-new"
_PACE_S = 2
_WAIT_S = 120.0
_STREAK = 3
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})

# What AWS answers, per phase and probe: "ok", or ("denied", reason) for an AccessDenied whose
# message the check builds from the caller and the queue. Probes: who (old session of the deleted
# role, or a new session of the recreated one) and what (SendMessage to the queue whose policy
# names the session ARN or the role ARN; GetQueueAttributes, granted only by the role's policy).
# A deleted identity's session credential, once the deletion reaches STS and the services.
_INVALID_TOKEN = ("InvalidClientTokenId", "The security token included in the request is invalid.")
_EXPECTED = {
    ("live", "old", "identity"): "ok",
    ("live", "old", "send_session_grant"): "ok",
    ("live", "old", "send_role_grant"): "ok",
    ("live", "old", "read_identity_grant"): "ok",
    ("deleted", "old", "identity"): "invalid-token",
    ("deleted", "old", "send_session_grant"): "invalid-token",
    ("deleted", "old", "send_role_grant"): "invalid-token",
    ("deleted", "old", "read_identity_grant"): "invalid-token",
    ("recreated", "old", "send_session_grant"): "invalid-token",
    ("recreated", "old", "send_role_grant"): "invalid-token",
    ("recreated", "old", "read_identity_grant"): "invalid-token",
    ("recreated", "new", "send_role_grant"): ("denied", "identity"),
    ("recreated", "new", "read_identity_grant"): "ok",
}
# How the role grant's Principal reads back once the role is gone: its unique id, not its ARN.
_EXPECTED_STORED = {"session_grant": "<role-id>:" + OLD_SESSION, "role_grant": "<role-id>"}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its role is deleted, a session's credential is refused as an invalid token by STS and
    SQS alike, whatever a queue policy names, even after a role of the same name is recreated, and
    policies naming the session or the role are rewritten to the role's unique id.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    account, region = ctx.account, ctx.region
    iam, sqs = ctx.client("iam"), ctx.client("sqs")

    queues = {}
    for grant in ("session_grant", "role_grant"):
        name = ctx.unique_name("sim2real-behav-delrole-")
        time.sleep(_PACE_S)  # pacing between mutating calls
        url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        queues[grant] = (url, f"arn:aws:sqs:{region}:{account}:{name}")

    role_name = ctx.unique_name("sim2real-behav-delrole-role-")
    role_arn = f"arn:aws:iam::{account}:role/{role_name}"
    _make_role(ctx, iam, account, role_name, queues["session_grant"][1])
    old_creds = _session(ctx, role_arn, OLD_SESSION)
    old, old_sts = ctx.client("sqs", creds=old_creds), ctx.client("sts", creds=old_creds)
    old_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{OLD_SESSION}"

    for grant, principal in (("session_grant", old_arn), ("role_grant", role_arn)):
        url, arn = queues[grant]
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": principal},
            "Action": "sqs:SendMessage", "Resource": arn}]}
        time.sleep(_PACE_S)  # pacing between mutating calls
        _put_queue_policy(ctx, sqs, url, doc)

    def probes(client, sts_client=None):
        out = {}
        if sts_client is not None:
            out["identity"] = lambda: sts_client.get_caller_identity()
        for grant in ("session_grant", "role_grant"):
            out[f"send_{grant}"] = lambda u=queues[grant][0]: _send(client, u)
        out["read_identity_grant"] = lambda: client.get_queue_attributes(
            QueueUrl=queues["session_grant"][0], AttributeNames=["QueueArn"])
        return out

    observed = {}
    # Live: every grant works; the queue policies take up to a minute to apply.
    for probe, fn in probes(old, old_sts).items():
        observed[("live", "old", probe)] = _until_ok(ctx, fn)

    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY)
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.delete_role(RoleName=role_name)
    _wait_gone(ctx, iam, role_name)
    # The deletion reaches the session once its credential is refused as invalid, if it is.
    observed[("deleted", "old", "read_identity_grant")] = _until_refused(
        ctx, probes(old)["read_identity_grant"])
    for probe, fn in probes(old, old_sts).items():
        if probe != "read_identity_grant":
            observed[("deleted", "old", probe)] = _outcome(ctx, fn, retry_fresh=False)

    stored = {}
    for grant in ("session_grant", "role_grant"):
        policy = json.loads(sqs.get_queue_attributes(
            QueueUrl=queues[grant][0], AttributeNames=["Policy"])["Attributes"]["Policy"])
        principal = policy["Statement"][0]["Principal"]["AWS"]
        stored[grant] = _shape(principal, role_arn, old_arn)

    # Recreated: a role of the same name and policy; the old session's answers, and a new session's.
    _make_role(ctx, iam, account, role_name, queues["session_grant"][1])
    new = ctx.client("sqs", creds=_session(ctx, role_arn, NEW_SESSION))
    _until_ok(ctx, probes(new)["read_identity_grant"])
    for probe, fn in probes(old).items():
        observed[("recreated", "old", probe)] = _outcome(ctx, fn, retry_fresh=False)
    for probe in ("send_role_grant", "read_identity_grant"):
        observed[("recreated", "new", probe)] = _outcome(ctx, probes(new)[probe])

    new_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{NEW_SESSION}"
    callers = {"old": old_arn, "new": new_arn}
    targets = {"send_session_grant": ("sendmessage", queues["session_grant"][1]),
               "send_role_grant": ("sendmessage", queues["role_grant"][1]),
               "read_identity_grant": ("getqueueattributes", queues["session_grant"][1])}
    want = {}
    for (phase, who, probe), expected in _EXPECTED.items():
        if expected == "ok":
            want[(phase, who, probe)] = ("OK", None)
        elif expected == "invalid-token":
            want[(phase, who, probe)] = _INVALID_TOKEN
        else:
            action, resource = targets[probe]
            want[(phase, who, probe)] = ("AccessDenied", _denied(callers[who], action, resource))
    got = {k: observed.get(k) for k in want}
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    wrong = [f"{k}: got {got[k]!r}" for k in want if got[k] != want[k]]
    if stored != _EXPECTED_STORED:
        wrong.append(f"stored principals {stored!r}")
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


_POLICY = "sim2real-behav-delrole-policy"


def _denied(caller: str, action: str, resource: str) -> str:
    """SQS's AccessDenied text when no policy allows the action for the caller."""
    return (f"User: {caller} is not authorized to perform: sqs:{action} on resource: {resource} "
            f"because no identity-based policy allows the sqs:{action} action")


def _shape(principal, role_arn: str, session_arn: str) -> str:
    """A stored Principal with the role's ARN, the session's ARN and a role id abbreviated."""
    text = str(principal).replace(session_arn, "<session-arn>").replace(role_arn, "<role-arn>")
    return re.sub(r"AROA[A-Z0-9]{16,}", "<role-id>", text)


def _make_role(ctx, iam, account: str, name: str, read_arn: str) -> None:
    """A role the account may assume whose only grant is GetQueueAttributes on one queue."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:GetQueueAttributes", "Resource": read_arn}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY),
                             "NoSuchEntity"))


def _send(client, url: str):
    time.sleep(_PACE_S)  # pacing between mutating calls
    return client.send_message(QueueUrl=url, MessageBody="probe")


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn, retry_fresh: bool = True):
    """("OK", None) when fn succeeds, else (code, message); with retry_fresh, a code of credentials
    still propagating is retried within a bound (not once the credential is known refused)."""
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
    """fn's outcome once it succeeds, retrying AccessDenied while policies apply."""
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
    while run < _STREAK:
        run = run + 1 if probe() else 0
        if run >= _STREAK:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not observed within {_WAIT_S}s")
        time.sleep(2)


def _wait_gone(ctx, iam, name: str) -> None:
    def gone():
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return True
            raise
        return False

    _wait_streak(ctx, gone, "GetRole answering NoSuchEntity for the deleted role")


def _session(ctx, role_arn: str, session_name: str) -> dict:
    """Credentials of a session of role_arn, retrying while a new role is not yet assumable."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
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
