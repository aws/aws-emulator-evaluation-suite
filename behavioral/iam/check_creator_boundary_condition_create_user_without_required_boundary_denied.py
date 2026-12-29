"""creator-boundary-condition-create-user-without-required-boundary-denied."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "creator-boundary-condition-create-user-without-required-boundary-denied"
GROUP = "permissions-boundary"
SERVICES = ["iam"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(call):
    """(code, message) of a call expected to be refused; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


_POINTER = re.compile(
    r"\. Go to (?P<link>\S+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (?P<authz>[0-9a-z]{16,64})\Z"
)


def _authz_pointer(message):
    """The pointer IAM appends to a denial, checked by structure: an https IAM
    console page whose fragment names the same authorization id the text ends with.
    """
    found = _POINTER.search(message or "")
    assert found, f"the denial does not end with an authorization pointer: {message!r}"
    authz, link = found["authz"], urllib.parse.urlsplit(found["link"])
    host = link.hostname or ""
    page = (link.scheme, host.split(".")[1:2], link.path, link.fragment)
    assert page == ("https", ["console"], "/iam/home", f"/authorization-details/{authz}"), (
        f"the denial's authorization link is {found['link']!r}"
    )
    assert urllib.parse.parse_qs(link.query).get("region") == [host.split(".")[0]], (
        f"the authorization link's region does not match its console host: {found['link']!r}"
    )
    return (
        f". Go to {found['link']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {authz}"
    )


def _gone_ok(undo, *missing):
    """A teardown that treats only ``missing`` codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _when_effective(call, ctx, waiting_on):
    """Retry ``call`` while a fresh key or policy has not reached IAM's readers yet (bounded)."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 90.0)))
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientTokenId", "AccessDenied") or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{waiting_on} never took effect within 10 attempts")


def _managed_policy(ctx, iam, stem, statements):
    name = ctx.unique_name(stem)
    arn = iam.create_policy(
        PolicyName=name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=_LABEL,
    )["Policy"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(name)}", arn), (
        f"CreatePolicy returned Arn {arn!r}"
    )
    return arn


def _read_user(iam, name):
    """GetUser for a user just created, retried while the new user is not yet readable."""
    for attempt in range(10):
        try:
            return iam.get_user(UserName=name)["User"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == 9:
                raise
        time.sleep(min(2.0 ** attempt, 8.0))
    raise AssertionError(f"user {name!r} never became readable")


def _drop_user(iam, name):
    try:
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _key_lag(call):
    """``call()``, retried a bounded number of times while IAM still reports the new key unknown
    or denies without naming a reason, as it does before the caller's policies have settled.
    """
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            unsettled = err["Code"] == "InvalidClientTokenId" or (
                err["Code"] == "AccessDenied" and " because " not in err.get("Message", ""))
            if not unsettled or attempt == 9:
                raise
        time.sleep(min(2.0 ** attempt, 16.0))
    raise AssertionError("the new access key was never accepted")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A creator whose own permissions boundary allows iam:CreateUser only with a named boundary
    is refused AccessDenied when it omits that boundary: no user appears, and the same request
    carrying the named boundary then creates the user.
    """
    iam = ctx.client("iam")
    path = f"/{ctx.unique_name('sim2real-cbd-')}/"

    # The boundary every created user must carry; its own content is irrelevant to the claim.
    required = _managed_policy(ctx, iam, "sim2real-cbd-req-", [
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
    ])
    # The creator's own boundary: CreateUser passes it only when the request names `required`.
    creator_ceiling = _managed_policy(ctx, iam, "sim2real-cbd-ceil-", [
        {
            "Sid": "CreateOnlyBoundedUsers",
            "Effect": "Allow",
            "Action": "iam:CreateUser",
            "Resource": "*",
            "Condition": {"StringEquals": {"iam:PermissionsBoundary": required}},
        },
        {"Sid": "TagNewUsers", "Effect": "Allow", "Action": ["iam:TagUser", "iam:ListUserTags"],
         "Resource": "*"},
    ])

    creator = ctx.unique_name("sim2real-cbd-creator-")
    made = iam.create_user(UserName=creator, PermissionsBoundary=creator_ceiling, Tags=_LABEL)
    ctx.on_cleanup(lambda: _drop_user(iam, creator))
    creator_arn = made["User"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(creator)}", creator_arn), (
        f"CreateUser returned Arn {creator_arn!r}"
    )
    partition = creator_arn.split(":")[1]

    # The identity policy grants CreateUser under the path with no condition at all, so the only
    # statement that can refuse a request lacking the boundary is the creator's own boundary.
    iam.put_user_policy(
        UserName=creator,
        PolicyName="sim2real-cbd-grant",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iam:CreateUser",
                 "Resource": f"arn:{partition}:iam::{ctx.account}:user{path}*"},
                {"Effect": "Allow", "Action": ["iam:TagUser", "iam:ListUserTags"], "Resource": "*"},
            ],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_user_policy(UserName=creator, PolicyName="sim2real-cbd-grant"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=creator)["AccessKey"]
    ctx.on_cleanup(_gone_ok(
        lambda k=key["AccessKeyId"]: iam.delete_access_key(UserName=creator, AccessKeyId=k),
        "NoSuchEntity",
    ))
    as_creator = ctx.client("iam", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    bounded = ctx.unique_name("sim2real-cbd-ok-")
    unbounded = ctx.unique_name("sim2real-cbd-none-")
    for name in (bounded, unbounded):
        ctx.on_cleanup(lambda n=name: _drop_user(iam, n))

    # Positive control: the request that names the required boundary goes through.
    _when_effective(
        lambda: as_creator.create_user(
            UserName=bounded, Path=path, PermissionsBoundary=required, Tags=_LABEL),
        ctx, "the creator's new key and policies",
    )
    control = _read_user(iam, bounded)
    control_boundary = control.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    assert control_boundary == required, (
        f"the control user carries boundary {control_boundary!r}, expected {required!r}"
    )

    # Break one thing: the same request without PermissionsBoundary.
    code, message = _refusal(
        lambda: _key_lag(lambda: as_creator.create_user(UserName=unbounded, Path=path, Tags=_LABEL)))
    head = (
        f"User: {creator_arn} is not authorized to perform: iam:CreateUser on resource: "
        f"arn:{partition}:iam::{ctx.account}:user{path}{unbounded} because no permissions "
        f"boundary allows the iam:CreateUser action"
    )
    assert code == "AccessDenied", f"CreateUser without the required boundary answered {code!r}"
    expected = head + _authz_pointer(message)
    assert (code, message) == ("AccessDenied", expected), (
        f"CreateUser without the required boundary answered {(code, message)!r}"
    )

    absent = _refusal(lambda: iam.get_user(UserName=unbounded))
    assert absent == ("NoSuchEntity", f"The user with name {unbounded} cannot be found."), (
        f"the refused user should not exist; GetUser answered {absent!r}"
    )

    # Restore: the identical name with the required boundary is accepted.
    _key_lag(lambda: as_creator.create_user(
        UserName=unbounded, Path=path, PermissionsBoundary=required, Tags=_LABEL))
    restored = _read_user(iam, unbounded)
    restored_boundary = restored.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    assert (restored["Path"], restored_boundary) == (path, required), (
        f"the restored user reads path {restored['Path']!r} and boundary {restored_boundary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
