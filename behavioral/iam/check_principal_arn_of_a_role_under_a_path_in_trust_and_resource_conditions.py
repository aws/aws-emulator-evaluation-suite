"""principal-arn-of-a-role-under-a-path-in-trust-and-resource-conditions."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "principal-arn-of-a-role-under-a-path-in-trust-and-resource-conditions"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_STREAK = 3
_WAIT_S = 180.0
_ASSUME_S = 60.0
_PATH = "/sim2real/behav/"
_SESSIONS = ("alpha", "beta")

# AssumeRole per target trust policy and session name: "OK" or "denied".
_EXPECTED_ASSUME = {
    ("principal-arn-with-path", "alpha"): "OK",
    ("principal-arn-without-path", "alpha"): "denied",
    ("principal-with-path-session-alpha", "alpha"): "OK",
    ("principal-with-path-session-alpha", "beta"): "denied",
}
# CreateRole naming the caller in Principal by its ARN without the path: "OK" or refused.
_EXPECTED_PATHLESS_PRINCIPAL = "MalformedPolicyDocument"
# Queue reads under Deny statements conditioned on aws:PrincipalArn: "OK" or "explicit".
_EXPECTED_QUEUE = {"with-path": "explicit", "without-path": "OK"}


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
    "plane:control",
)
def run(ctx) -> None:
    """aws:PrincipalArn of a session of a role under a path is the role ARN with its path.

    Trust conditions on it and on sts:RoleSessionName, and a queue-policy Deny on it, decide so.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalarn
    """
    account = ctx.account
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    root = f"arn:aws:iam::{account}:root"

    queue_name = ctx.unique_name("sim2real-behav-patharn-")
    url = _paced(lambda: sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK}))[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(lambda: sqs.delete_queue(QueueUrl=url)),
            "AWS.SimpleQueueService.NonExistentQueue",
        )
    )
    queue_arn = f"arn:aws:sqs:{ctx.region}:{account}:{queue_name}"

    caller_name = ctx.unique_name("sim2real-behav-patharn-caller-")
    caller_arn = _create_role(ctx, iam, caller_name, _trust({"AWS": root}), path=_PATH)
    assert caller_arn == f"arn:aws:iam::{account}:role{_PATH}{caller_name}", caller_arn
    pathless = f"arn:aws:iam::{account}:role/{caller_name}"
    reads = ["sqs:GetQueueAttributes", "sqs:ListQueueTags", "sqs:ListDeadLetterSourceQueues"]
    _paced(
        lambda: iam.put_role_policy(
            RoleName=caller_name,
            PolicyName="allow",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
                        {"Effect": "Allow", "Action": reads, "Resource": queue_arn},
                    ],
                }
            ),
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(
                lambda: iam.delete_role_policy(RoleName=caller_name, PolicyName="allow")
            ),
            "NoSuchEntity",
        )
    )

    def condition(key, value):
        return {"StringEquals": {key: value}}

    targets = {
        "principal-arn-with-path": _trust({"AWS": root}, condition("aws:PrincipalArn", caller_arn)),
        "principal-arn-without-path": _trust(
            {"AWS": root}, condition("aws:PrincipalArn", pathless)
        ),
        "principal-with-path-session-alpha": _trust(
            {"AWS": caller_arn}, condition("sts:RoleSessionName", "alpha")
        ),
    }
    target_arns = {
        label: _create_role(ctx, iam, ctx.unique_name("sim2real-behav-patharn-t-"), doc)
        for label, doc in targets.items()
    }
    observed: dict = {}
    try:
        _create_role(
            ctx, iam, ctx.unique_name("sim2real-behav-patharn-np-"), _trust({"AWS": pathless})
        )
        observed["pathless-principal"] = "OK"
    except ClientError as exc:
        observed["pathless-principal"] = exc.response.get("Error", {}).get("Code")

    sessions = {}
    for session in _SESSIONS:
        creds = _assume(ctx, ctx.client("sts"), caller_arn, session, _ASSUME_S)
        assert isinstance(creds, dict), f"the caller role was never assumable: {creds!r}"
        sessions[session] = ctx.client("sts", creds=creds)
    for label, session in _EXPECTED_ASSUME:
        got = _assume(ctx, sessions[session], target_arns[label], session, _ASSUME_S)
        observed[(label, session)] = "OK" if isinstance(got, dict) else got

    _paced(
        lambda: sqs.set_queue_attributes(
            QueueUrl=url,
            Attributes={
                "Policy": json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "Control",
                                "Effect": "Deny",
                                "Principal": {"AWS": caller_arn},
                                "Action": "sqs:ListDeadLetterSourceQueues",
                                "Resource": queue_arn,
                            },
                            {
                                "Sid": "WithPath",
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "sqs:GetQueueAttributes",
                                "Resource": queue_arn,
                                "Condition": condition("aws:PrincipalArn", caller_arn),
                            },
                            {
                                "Sid": "WithoutPath",
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "sqs:ListQueueTags",
                                "Resource": queue_arn,
                                "Condition": condition("aws:PrincipalArn", pathless),
                            },
                        ],
                    }
                )
            },
        )
    )
    queue_creds = _assume(ctx, ctx.client("sts"), caller_arn, "alpha", _ASSUME_S)
    client = ctx.client("sqs", creds=queue_creds)
    _await(
        ctx,
        lambda: (
            _outcome(lambda: client.list_dead_letter_source_queues(QueueUrl=url))[0]
            == "AccessDenied"
        ),
        "the queue policy's control Deny in effect",
    )
    session_arn = f"arn:aws:sts::{account}:assumed-role/{caller_name}/alpha"
    observed["with-path"] = _settled(
        ctx,
        lambda: _outcome(
            lambda: client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        ),
    )
    observed["without-path"] = _settled(
        ctx, lambda: _outcome(lambda: client.list_queue_tags(QueueUrl=url))
    )

    want: dict = {"pathless-principal": _EXPECTED_PATHLESS_PRINCIPAL}
    for (label, session), verdict in _EXPECTED_ASSUME.items():
        caller = f"arn:aws:sts::{account}:assumed-role/{caller_name}/{session}"
        want[(label, session)] = (
            "OK"
            if verdict == "OK"
            else (
                "AccessDenied",
                f"User: {caller} is not authorized to perform: sts:AssumeRole on resource: "
                f"{target_arns[label]}",
            )
        )
    for label, action in (("with-path", "getqueueattributes"), ("without-path", "listqueuetags")):
        want[label] = (
            ("OK", None)
            if _EXPECTED_QUEUE[label] == "OK"
            else (
                "AccessDenied",
                f"User: {session_arn} is not authorized to perform: sqs:{action} on resource: "
                f"{queue_arn} with an explicit deny in a resource-based policy",
            )
        )
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    wrong = [f"{k}: got {observed.get(k)!r}" for k in want if observed.get(k) != want[k]]
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


def _trust(principal: dict, condition: dict | None = None) -> dict:
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def _paced(call):
    """A mutating call, spaced from the previous one."""
    time.sleep(_PACE_S)
    return call()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    span = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    return time.monotonic() + span


def _outcome(fn):
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), _plain(err.get("Message"))
    return "OK", None


def _await(ctx, ready, what: str) -> None:
    end = _deadline(ctx, _WAIT_S)
    while not ready():
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached within {_WAIT_S}s")
        time.sleep(2)


def _settled(ctx, probe):
    """The outcome ``probe`` gives on several consecutive reads."""
    end = _deadline(ctx, _WAIT_S)
    seen = []
    while True:
        seen.append(probe())
        if len(seen) >= _STREAK and len(set(seen[-_STREAK:])) == 1:
            return seen[-1]
        if time.monotonic() >= end:
            raise AssertionError(f"no stable outcome within {_WAIT_S}s; reads {seen[-8:]!r}")
        time.sleep(2)


def _create_role(ctx, iam, name: str, trust: dict, path: str = "/") -> str:
    arn = _paced(
        lambda: iam.create_role(
            RoleName=name,
            Path=path,
            AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_role(RoleName=name)), "NoSuchEntity")
    )
    return arn


def _assume(ctx, sts, role_arn: str, session: str, cap_s: float):
    """Session credentials, or the (code, message) of an AccessDenied that outlasts ``cap_s``.

    A new role or trust policy propagates for a while, so AccessDenied is read again until then.
    """
    end = _deadline(ctx, cap_s)
    while True:
        time.sleep(_PACE_S)
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") != "AccessDenied" or time.monotonic() >= end:
                return err.get("Code"), _plain(err.get("Message"))
            continue
        return {
            "aws_access_key_id": got["AccessKeyId"],
            "aws_secret_access_key": got["SecretAccessKey"],
            "aws_session_token": got["SessionToken"],
        }


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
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
