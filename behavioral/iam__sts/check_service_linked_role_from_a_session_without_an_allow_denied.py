"""service-linked-role-from-a-session-without-an-allow-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-linked-role-from-a-session-without-an-allow-denied"
GROUP = "authorization"
SERVICES = ["iam", "sts"]

_INLINE = "read-own-role"
# A service whose service-linked role takes a CustomSuffix, so a fresh suffix names no existing role.
_SERVICE = "autoscaling.amazonaws.com"
_ROLE_PREFIX = "AWSServiceRoleForAutoScaling_"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that returns is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused and returned {answer!r}")


def _ignore_missing(fn):
    """Teardown running ``fn``; IAM's NoSuchEntity is the only answer read as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return call


def _drop_if_created(iam, name: str):
    """Teardown for a linked role the refused request must not have made: delete it only if it exists."""

    def call() -> None:
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        iam.delete_service_linked_role(RoleName=name)

    return call


def _with_backoff(fn, *codes: str):
    """``fn()``, retried with backoff while a new role or its policy answers one of ``codes``."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without an answer")


def _names_under(iam, prefix: str) -> list[str]:
    """Every role name ListRoles returns under ``prefix``, across all pages."""
    pages = iam.get_paginator("list_roles").paginate(PathPrefix=prefix)
    return [r["RoleName"] for page in pages for r in page["Roles"]]


def _listed(iam, prefix: str, name: str) -> list[str]:
    """The names under ``prefix``, polled a bounded number of times until the new ``name`` is listed."""
    pause = 1.0
    for _ in range(10):
        names = _names_under(iam, prefix)
        if name in names:
            return names
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session no policy allows iam:CreateServiceLinkedRole is AccessDenied for a real service
    principal and creates nothing; an unknown principal is refused as an invalid service name first.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = sts.get_caller_identity()
    assert caller["Account"] == ctx.account, f"the caller resolves to another account: {caller!r}"
    partition = caller["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-slrd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    own_path = f"/{role}/"
    role_arn = iam.create_role(
        RoleName=role, Path=own_path, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=role: iam.delete_role(RoleName=n)))
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}],
    }))
    ctx.on_cleanup(_ignore_missing(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName=_INLINE)
    ))

    assumed = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="no-slr-allow"), "AccessDenied"
    )
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    expected_session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/no-slr-allow"
    assert session_arn == expected_session, f"the session ARN has another form (length {len(session_arn)})"
    c = assumed["Credentials"]
    scoped = ctx.client("iam", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })

    # Positive control: the session's one allowed IAM action works once its policy is effective.
    own = _with_backoff(lambda: scoped.get_role(RoleName=role), "AccessDenied")["Role"]
    assert own["Arn"] == role_arn, f"the session read back a role of another ARN: {own['Arn']!r}"

    unknown = f"{ctx.unique_name('sim2real-nosvc-')}.amazonaws.com"
    got = _refused(lambda: scoped.create_service_linked_role(AWSServiceName=unknown))
    assert got == ("AccessDenied", f"{unknown} is not a valid AWS service name (Service Principal)"), (
        f"an unknown service principal from the session gave {got!r}"
    )

    suffix = ctx.unique_name("s2r")
    linked = f"{_ROLE_PREFIX}{suffix}"
    ctx.on_cleanup(_drop_if_created(iam, linked))
    got = _refused(
        lambda: scoped.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=suffix)
    )
    resource = f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/{_SERVICE}/{linked}"
    # IAM ends its own denial with a per-request authorization id, repeated in a console link.
    auth_id = got[1].rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{16,64}", auth_id), (
        f"the denial does not end in an authorization id (last word has length {len(auth_id)})"
    )
    assert got[0] == "AccessDenied", f"a real service principal from a session with no allow gave {got!r}"
    lead = (
        f"User: {session_arn} is not authorized to perform: iam:CreateServiceLinkedRole on "
        f"resource: {resource} because no identity-based policy allows the "
        "iam:CreateServiceLinkedRole action. Go to "
    )
    tail = (
        f"#/authorization-details/{auth_id} for complete details, or call the "
        "GetRequestAuthorizationDetails API with the following authorization id: "
        f"{auth_id}"
    )
    assert got[1].startswith(lead) and got[1].endswith(tail), (
        f"a real service principal from a session with no allow gave {got!r}"
    )
    # The console link's host and region vary with the partition, so only its form is fixed.
    link = got[1][len(lead):-len(tail)]
    assert re.fullmatch(r"https://[a-z0-9.-]+/iam/home\?region=[a-z0-9-]+", link), (
        f"the denial's console link has another form: {link!r}"
    )

    absent = _refused(lambda: iam.get_role(RoleName=linked))
    assert absent == ("NoSuchEntity", f"The role with name {linked} cannot be found."), (
        f"reading the linked role the denied request names gave {absent!r}"
    )
    # Control: a path-prefix listing returns the check's own role under its own path.
    mine = _listed(iam, own_path, role)
    assert mine == [role], f"the listing under the check's own path held {len(mine)} role(s)"
    linked_path = f"/aws-service-role/{_SERVICE}/"
    near = _names_under(iam, linked_path)
    assert linked not in near, "the denied request left a linked role under the service's path"
    stray = _names_under(iam, f"/aws-service-role/{unknown}/")
    assert stray == [], f"{len(stray)} role(s) exist under the refused unknown principal's path"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
