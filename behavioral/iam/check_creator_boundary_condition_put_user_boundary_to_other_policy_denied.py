"""creator-boundary-condition-put-user-boundary-to-other-policy-denied."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "creator-boundary-condition-put-user-boundary-to-other-policy-denied"
GROUP = "permissions-boundary"
SERVICES = ["iam"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _denied(call):
    """(code, message) of a refused call; a call that is accepted raises."""
    try:
        out = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {out!r}")


_TRAILER = re.compile(
    r"\. Go to (?P<url>\S+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (?P<auth>[0-9a-z]{16,64})\Z"
)


def _console_pointer(message):
    """The authorization-details pointer an access denial ends with: an https IAM
    console page in the region its host names, linking the authorization id the text closes on.
    """
    part = _TRAILER.search(message or "")
    assert part, f"no authorization-details pointer closes the denial: {message!r}"
    auth, url = part["auth"], urllib.parse.urlsplit(part["url"])
    labels = (url.hostname or "").split(".")
    shape = (url.scheme, labels[1:2], url.path, url.fragment,
             urllib.parse.parse_qs(url.query).get("region"))
    assert shape == ("https", ["console"], "/iam/home", f"/authorization-details/{auth}",
                     labels[:1]), f"the denial links {part['url']!r}"
    return (
        f". Go to {part['url']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth}"
    )


def _deleter(fn, *absent_codes):
    """Teardown running ``fn``; anything but the named not-found codes raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _after_propagation(ctx, call):
    """Run ``call``, retrying a bounded number of times while new credentials or grants settle."""
    left = ctx.time_left()
    give_up = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 90.0)))
    nap = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            if time.monotonic() > give_up:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 16.0)
    raise AssertionError("the delegated credentials never became effective in 10 tries")


def _boundary_of(iam, user, expected):
    """The user's boundary ARN, re-read a bounded number of times until it reads ``expected``."""
    seen = None
    for attempt in range(8):
        seen = iam.get_user(UserName=user)["User"].get("PermissionsBoundary", {}).get(
            "PermissionsBoundaryArn")
        if seen == expected:
            return seen
        time.sleep(min(2.0 ** attempt, 8.0))
    return seen


def _policy(ctx, iam, stem, statements):
    name = ctx.unique_name(stem)
    arn = iam.create_policy(
        PolicyName=name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=_TAG,
    )["Policy"]["Arn"]
    ctx.on_cleanup(_deleter(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(name)}", arn), (
        f"CreatePolicy answered Arn {arn!r}"
    )
    return arn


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
    """A delegate whose own boundary allows iam:PutUserPermissionsBoundary only for one named policy
    is refused AccessDenied when setting another policy, and the user's boundary stays unset.
    """
    iam = ctx.client("iam")
    branch = f"/{ctx.unique_name('sim2real-cbp-')}/"

    approved = _policy(ctx, iam, "sim2real-cbp-approved-", [
        {"Effect": "Allow", "Action": "iam:ListUsers", "Resource": "*"},
    ])
    other = _policy(ctx, iam, "sim2real-cbp-other-", [
        {"Effect": "Allow", "Action": "iam:ListGroups", "Resource": "*"},
    ])
    limit = _policy(ctx, iam, "sim2real-cbp-limit-", [
        {"Effect": "Allow", "Action": "iam:PutUserPermissionsBoundary", "Resource": "*",
         "Condition": {"StringEquals": {"iam:PermissionsBoundary": approved}}},
    ])

    # Two users the delegate manages, both created here without any boundary.
    subjects = []
    for stem in ("sim2real-cbp-twin-", "sim2real-cbp-subj-"):
        name = ctx.unique_name(stem)
        iam.create_user(UserName=name, Path=branch, Tags=_TAG)
        ctx.on_cleanup(_deleter(lambda n=name: iam.delete_user(UserName=n), "NoSuchEntity"))
        # A boundary set during the check must go before its user can be deleted.
        ctx.on_cleanup(_deleter(
            lambda n=name: iam.delete_user_permissions_boundary(UserName=n), "NoSuchEntity"))
        subjects.append(name)
    twin, subject = subjects

    delegate = ctx.unique_name("sim2real-cbp-delegate-")
    delegate_arn = iam.create_user(
        UserName=delegate, PermissionsBoundary=limit, Tags=_TAG)["User"]["Arn"]
    ctx.on_cleanup(_deleter(lambda: iam.delete_user(UserName=delegate), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(delegate)}", delegate_arn
    ), f"CreateUser answered Arn {delegate_arn!r}"
    partition = delegate_arn.split(":")[1]
    iam.put_user_policy(UserName=delegate, PolicyName="sim2real-cbp-manage", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:PutUserPermissionsBoundary",
                       "Resource": f"arn:{partition}:iam::{ctx.account}:user{branch}*"}],
    }))
    ctx.on_cleanup(_deleter(
        lambda: iam.delete_user_policy(UserName=delegate, PolicyName="sim2real-cbp-manage"),
        "NoSuchEntity",
    ))
    secret = iam.create_access_key(UserName=delegate)["AccessKey"]
    ctx.on_cleanup(_deleter(
        lambda k=secret["AccessKeyId"]: iam.delete_access_key(UserName=delegate, AccessKeyId=k),
        "NoSuchEntity",
    ))
    as_delegate = ctx.client("iam", creds={
        "aws_access_key_id": secret["AccessKeyId"],
        "aws_secret_access_key": secret["SecretAccessKey"],
    })

    # Positive control on the twin: the approved policy is accepted.
    _after_propagation(ctx, lambda: as_delegate.put_user_permissions_boundary(
        UserName=twin, PermissionsBoundary=approved))
    twin_boundary = _boundary_of(iam, twin, approved)
    assert twin_boundary == approved, f"the twin's boundary reads {twin_boundary!r}"

    # Break one thing: the other policy, which the delegate's own boundary does not allow.
    code, message = _denied(lambda: _key_lag(lambda: as_delegate.put_user_permissions_boundary(
        UserName=subject, PermissionsBoundary=other)))
    assert code == "AccessDenied", f"PutUserPermissionsBoundary with the other policy: {code!r}"
    lead = (
        f"User: {delegate_arn} is not authorized to perform: iam:PutUserPermissionsBoundary on "
        f"resource: user {subject} because no permissions boundary "
        f"allows the iam:PutUserPermissionsBoundary action"
    )
    want = lead + _console_pointer(message)
    assert (code, message) == ("AccessDenied", want), (
        f"PutUserPermissionsBoundary with the other policy answered {(code, message)!r}"
    )
    untouched = iam.get_user(UserName=subject)["User"].get("PermissionsBoundary")
    assert untouched is None, f"the refused call left the subject's boundary as {untouched!r}"

    # Restore: the identical call naming the approved policy succeeds on the same user.
    _key_lag(lambda: as_delegate.put_user_permissions_boundary(
        UserName=subject, PermissionsBoundary=approved))
    fixed = _boundary_of(iam, subject, approved)
    assert fixed == approved, f"after the approved call the subject's boundary reads {fixed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
