"""creator-boundary-condition-create-role-without-required-boundary-denied."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "creator-boundary-condition-create-role-without-required-boundary-denied"
GROUP = "permissions-boundary"
SERVICES = ["iam"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _refused(call):
    """(code, message) for a call that must be refused; acceptance raises."""
    try:
        reply = call()
    except ClientError as exc:
        detail = exc.response.get("Error", {})
        return detail.get("Code"), detail.get("Message")
    raise AssertionError(f"the call should have been refused; it returned {reply!r}")


_DETAILS = re.compile(
    r"\. Go to (?P<href>\S+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (?P<ident>[0-9a-z]{16,64})\Z"
)


def _pointer(message):
    """Trailing text of an IAM access denial, checked by structure: an https
    IAM console link whose fragment and closing id are one authorization id.
    """
    hit = _DETAILS.search(message or "")
    assert hit, f"the denial carries no authorization pointer: {message!r}"
    ident, href = hit["ident"], urllib.parse.urlsplit(hit["href"])
    host = (href.hostname or "").split(".")
    assert (href.scheme, host[1:2], href.path) == ("https", ["console"], "/iam/home"), (
        f"the denial links {hit['href']!r}"
    )
    assert href.fragment == f"/authorization-details/{ident}", (
        f"the link's fragment {href.fragment!r} names another authorization than {ident!r}"
    )
    assert urllib.parse.parse_qs(href.query).get("region") == host[:1], (
        f"the link's region and console host differ: {hit['href']!r}"
    )
    return (
        f". Go to {hit['href']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {ident}"
    )


def _remove(fn, *missing):
    """Teardown wrapper: only ``missing`` codes mean the resource is already gone."""

    def body() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return body


def _settled(ctx, call):
    """``call()`` with bounded retries while a fresh key or grant has not reached every reader."""
    left = ctx.time_left()
    end = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 90.0)))
    delay = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            if time.monotonic() > end:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the creator's credentials never became effective in 10 tries")


def _role(iam, name):
    """GetRole of a role just created, retried a bounded number of times while it is unseen."""
    for attempt in range(10):
        try:
            return iam.get_role(RoleName=name)["Role"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == 9:
                raise
        time.sleep(min(2.0 ** attempt, 8.0))
    raise AssertionError(f"role {name!r} never became readable")


def _drop_role(iam, name):
    try:
        iam.delete_role(RoleName=name)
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
    """A creator whose own permissions boundary allows iam:CreateRole only with a named boundary is
    refused AccessDenied for a role without it: no role appears, and adding the boundary succeeds.
    """
    iam = ctx.client("iam")
    prefix = f"/{ctx.unique_name('sim2real-cbr-')}/"

    def policy(stem, statements):
        name = ctx.unique_name(stem)
        arn = iam.create_policy(
            PolicyName=name,
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
            Tags=_TAGS,
        )["Policy"]["Arn"]
        ctx.on_cleanup(_remove(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
        assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(name)}", arn), (
            f"CreatePolicy gave Arn {arn!r}"
        )
        return arn

    mandated = policy("sim2real-cbr-mandated-", [
        {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "*"},
    ])
    own_limit = policy("sim2real-cbr-limit-", [
        {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": "*",
         "Condition": {"StringEquals": {"iam:PermissionsBoundary": mandated}}},
        {"Effect": "Allow", "Action": ["iam:TagRole", "iam:ListRoleTags"], "Resource": "*"},
    ])

    maker = ctx.unique_name("sim2real-cbr-maker-")
    maker_arn = iam.create_user(
        UserName=maker, PermissionsBoundary=own_limit, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(_remove(lambda: iam.delete_user(UserName=maker), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(maker)}", maker_arn), (
        f"CreateUser gave Arn {maker_arn!r}"
    )
    partition = maker_arn.split(":")[1]
    iam.put_user_policy(UserName=maker, PolicyName="sim2real-cbr-roles", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:CreateRole",
             "Resource": f"arn:{partition}:iam::{ctx.account}:role{prefix}*"},
            {"Effect": "Allow", "Action": ["iam:TagRole", "iam:ListRoleTags"], "Resource": "*"},
        ],
    }))
    ctx.on_cleanup(_remove(
        lambda: iam.delete_user_policy(UserName=maker, PolicyName="sim2real-cbr-roles"),
        "NoSuchEntity",
    ))
    pair = iam.create_access_key(UserName=maker)["AccessKey"]
    ctx.on_cleanup(_remove(
        lambda k=pair["AccessKeyId"]: iam.delete_access_key(UserName=maker, AccessKeyId=k),
        "NoSuchEntity",
    ))
    as_maker = ctx.client("iam", creds={
        "aws_access_key_id": pair["AccessKeyId"],
        "aws_secret_access_key": pair["SecretAccessKey"],
    })

    good = ctx.unique_name("sim2real-cbr-good-")
    bare = ctx.unique_name("sim2real-cbr-bare-")
    for name in (good, bare):
        ctx.on_cleanup(lambda n=name: _drop_role(iam, n))

    # Positive control: a role carrying the mandated boundary.
    _settled(ctx, lambda: as_maker.create_role(
        RoleName=good, Path=prefix, AssumeRolePolicyDocument=_TRUST,
        PermissionsBoundary=mandated, Tags=_TAGS))
    good_view = _role(iam, good).get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    assert good_view == mandated, f"the control role's boundary reads {good_view!r}"

    # Break one thing: the same request with no PermissionsBoundary.
    code, message = _refused(lambda: _key_lag(lambda: as_maker.create_role(
        RoleName=bare, Path=prefix, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)))
    assert code == "AccessDenied", f"CreateRole without the mandated boundary answered {code!r}"
    opening = (
        f"User: {maker_arn} is not authorized to perform: iam:CreateRole on resource: "
        f"arn:{partition}:iam::{ctx.account}:role{prefix}{bare} because no permissions boundary "
        f"allows the iam:CreateRole action"
    )
    expected = opening + _pointer(message)
    assert (code, message) == ("AccessDenied", expected), (
        f"CreateRole without the mandated boundary answered {(code, message)!r}"
    )
    missing = _refused(lambda: iam.get_role(RoleName=bare))
    assert missing == ("NoSuchEntity", f"The role with name {bare} cannot be found."), (
        f"the refused role should not exist; GetRole answered {missing!r}"
    )

    # Restore: the identical role name with the mandated boundary is created.
    _key_lag(lambda: as_maker.create_role(
        RoleName=bare, Path=prefix, AssumeRolePolicyDocument=_TRUST,
        PermissionsBoundary=mandated, Tags=_TAGS))
    bare_view = _role(iam, bare)
    bare_boundary = bare_view.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    assert (bare_view["Path"], bare_boundary) == (prefix, mandated), (
        f"the restored role reads path {bare_view['Path']!r} and boundary {bare_boundary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
