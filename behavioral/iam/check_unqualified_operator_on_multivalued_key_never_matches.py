"""unqualified-operator-on-multivalued-key-never-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unqualified-operator-on-multivalued-key-never-matches"
GROUP = "overly-permissive"
SERVICES = ["iam"]

SESSION = "sim2real-behav-tagkeys"
_PACE_S = 2
_POLL_S = 180.0
_STREAK = 3
_PROPAGATION = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_SENTINELS = ("sqs:ListQueueTags", "sqs:GetQueueAttributes")

# Each variant: the identity policy's TagQueue statements, the tag keys TagQueue sends, and the
# decision AWS makes. Variants sharing a policy run under one PutRolePolicy.
_ALLOW_TAG = {"Effect": "Allow", "Action": "sqs:TagQueue", "Resource": "*"}
_POLICY_EQUALS = [dict(_ALLOW_TAG, Condition={"StringEquals": {"aws:TagKeys": "team"}})]
_POLICY_LIKE = [dict(_ALLOW_TAG, Condition={"StringLike": {"aws:TagKeys": "te*"}})]
_POLICY_NOT_EQUALS = [
    _ALLOW_TAG,
    {"Effect": "Deny", "Action": "sqs:TagQueue", "Resource": "*",
     "Condition": {"StringNotEquals": {"aws:TagKeys": "team"}}},
]
_POLICY_ANY_NOT_EQUALS = [
    _ALLOW_TAG,
    {"Effect": "Deny", "Action": "sqs:TagQueue", "Resource": "*",
     "Condition": {"ForAnyValue:StringNotEquals": {"aws:TagKeys": "team"}}},
]
_POLICY_ANY_EQUALS = [dict(_ALLOW_TAG, Condition={"ForAnyValue:StringEquals": {"aws:TagKeys": "team"}})]

# (variant, statements, tag keys sent, expected: "allowed" | "implicit" | "explicit")
_VARIANTS = [
    ("a", _POLICY_EQUALS, ["team"], "implicit"),
    ("b", _POLICY_EQUALS, ["team", "env"], "implicit"),
    ("c", _POLICY_LIKE, ["team"], "implicit"),
    ("d", _POLICY_NOT_EQUALS, ["env"], "allowed"),
    ("e", _POLICY_NOT_EQUALS, ["team", "env"], "allowed"),
    ("h", _POLICY_ANY_NOT_EQUALS, ["env"], "explicit"),
    ("g", _POLICY_ANY_EQUALS, ["env"], "implicit"),
    ("f", _POLICY_ANY_EQUALS, ["team"], "allowed"),
]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StringEquals, StringLike and StringNotEquals on the multivalued key aws:TagKeys without a
    set qualifier never match sqs:TagQueue's tag keys, so the Allow refuses and the Deny does not
    bite; ForAnyValue controls match, and every outcome is read back from the queue's tags.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
    """
    account = ctx.client("sts").get_caller_identity()["Account"]
    region = ctx.region
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queue_name = ctx.unique_name("sim2real-behav-tagkeys-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue_name}"
    time.sleep(_PACE_S)  # pacing between mutating calls

    role_name, role_arn = _create_role(ctx, account)
    policy_name = "sim2real-behav-tagkeys-policy"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name),
                             "NoSuchEntity"))
    caller_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION}"

    restricted = None
    current = None
    flip = 0
    expected_tags = {"sim2real": CHECK}
    observed = {}
    for variant, statements, keys, decision in _VARIANTS:
        if statements is not current:
            time.sleep(_PACE_S)  # pacing between mutating calls
            on, off = _SENTINELS[flip % 2], _SENTINELS[(flip + 1) % 2]
            flip += 1
            doc = {"Version": "2012-10-17", "Statement": [
                *statements,
                {"Effect": "Allow", "Action": on, "Resource": queue_arn},
            ]}
            iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(doc))
            current = statements
            if restricted is None:
                restricted = ctx.client("sqs", creds=_assume(ctx, role_arn))
        # Before every TagQueue, also the second under one policy: a stale replica can answer for
        # the previous version after a first success.
        _await_policy(ctx, restricted, url, on, off)
        sent = {k: f"v-{variant}" for k in keys}
        tag = lambda: restricted.tag_queue(QueueUrl=url, Tags=sent)  # noqa: E731
        # A replica behind the sentinels can still refuse an allowed call: retry AccessDenied there
        # (bounded); a refusal that outlasts the window is what gets asserted.
        observed[variant] = _until_allowed(ctx, tag) if decision == "allowed" else _outcome(ctx, tag)
        if observed[variant] == ("OK", None):
            expected_tags.update(sent)
        # Read back after each call: an allowed call's tags are listed, a refused call's are not.
        _await_tags(ctx, sqs, url, expected_tags, f"the queue's tags after variant {variant}")

    for variant, _, keys, decision in _VARIANTS:
        if decision == "allowed":
            want = ("OK", None)
        else:
            want = ("AccessDenied", _denied_message(caller_arn, queue_arn, decision))
        assert observed[variant] == want, (
            f"variant {variant} (tag keys {keys}): expected {want!r}, got {observed[variant]!r}; "
            f"every variant: {observed!r}"
        )

    # Effect absent, by contrast with the last allowed write: the tags listed are exactly those
    # the allowed variants sent.
    want_tags = {"sim2real": CHECK}
    for variant, _, keys, decision in _VARIANTS:
        if decision == "allowed":
            want_tags.update({k: f"v-{variant}" for k in keys})
    final = _tags_of(sqs, url)
    assert final == want_tags, f"the queue must carry exactly {want_tags!r}, got {final!r}"


def _denied_message(caller_arn: str, queue_arn: str, decision: str) -> str:
    """The exact AccessDenied message real SQS returns for TagQueue refused by the identity
    policy: no statement allows it, or a Deny statement matches."""
    base = f"User: {caller_arn} is not authorized to perform: sqs:tagqueue on resource: {queue_arn} "
    if decision == "explicit":
        return base + "with an explicit deny in an identity-based policy"
    return base + "because no identity-based policy allows the sqs:tagqueue action"


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _outcome(ctx, fn, settle_s=60.0):
    """("OK", None) on success, else (error code, error message). Only credential-propagation
    codes are retried (bounded by the run budget); every other code is returned on first sight."""
    deadline = time.monotonic() + _budget_s(ctx, settle_s)
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _PROPAGATION:
                if time.monotonic() < deadline:
                    time.sleep(2)
                    continue
                if _budget_spent(ctx):
                    raise TimeoutError("fresh credentials: the run budget ended first; not graded") from exc
            return err.get("Code"), err.get("Message", "")
        return "OK", None


def _until_allowed(ctx, fn, cap_s=60.0):
    """_outcome(fn), retrying AccessDenied every 2 s until it succeeds or cap_s passes."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        got = _outcome(ctx, fn)
        if got[0] != "AccessDenied" or time.monotonic() >= deadline:
            if got[0] == "AccessDenied" and _budget_spent(ctx):
                raise TimeoutError("an allowed TagQueue: the run budget ended first; not graded")
            return got
        time.sleep(_PACE_S)


def _poll(ctx, probe, predicate, description):
    deadline = time.monotonic() + _budget_s(ctx, _POLL_S)
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not reached within {_POLL_S}s; last observation {last!r}")
        time.sleep(2)
        last = probe()
    return last


def _await_policy(ctx, client, url, on, off):
    """Wait until the new policy version is in effect: its sentinel action is allowed and the
    previous version's sentinel is refused, several times in a row. The sentinels are reads on the
    queue that no asserted outcome depends on."""
    calls = {
        "sqs:ListQueueTags": lambda: client.list_queue_tags(QueueUrl=url),
        "sqs:GetQueueAttributes": lambda: client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"]),
    }
    run = {"n": 0}

    def step():
        ok = _outcome(ctx, calls[on]) == ("OK", None) and _outcome(ctx, calls[off])[0] == "AccessDenied"
        run["n"] = run["n"] + 1 if ok else 0
        return run["n"]

    _poll(ctx, step, lambda n: n >= _STREAK, f"the policy granting {on} and not {off} in effect")


def _tags_of(client, url):
    return client.list_queue_tags(QueueUrl=url).get("Tags", {})


def _await_tags(ctx, client, url, expected, what):
    """Bounded read-after-write poll toward the exact expected tag map."""
    return _poll(ctx, lambda: _tags_of(client, url), lambda t: t == expected, what)


def _create_role(ctx, account):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-tagkeys-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, role["Arn"]


def _assume(ctx, role_arn, *, interval_s=2.0):
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if time.monotonic() > deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(f"role {role_arn}: the run budget ended first; not graded") from exc
                raise TimeoutError(f"role {role_arn} was never assumable") from exc
            time.sleep(interval_s)
    return {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }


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
