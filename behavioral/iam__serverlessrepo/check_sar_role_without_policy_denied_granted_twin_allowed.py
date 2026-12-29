"""sar-role-without-policy-denied-granted-twin-allowed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sar-role-without-policy-denied-granted-twin-allowed"
GROUP = "default-deny"
SERVICES = ["iam", "serverlessrepo"]

_SESSION = "sim2real-sar-default-deny"
_LIST_BUDGET_S = 180.0
# The codes a new session or a new inline policy answers before it is in effect.
_NOT_YET_IN_EFFECT = frozenset({"AccessDeniedException", "UnrecognizedClientException"})
_GRANTED = ["serverlessrepo:CreateApplication", "serverlessrepo:ListApplications"]
_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Description: One topic, published by a role that holds only the grant it needs.
Resources:
  Notices:
    Type: AWS::SNS::Topic
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the error ``fn`` raises; a success fails the check.

    A new session's keys can be refused as unrecognized until STS has propagated them, so that
    one code is retried a bounded number of times."""
    pause = 2.0
    for attempt in range(10):
        try:
            got = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(pause)
                pause = min(pause * 2, 20.0)
                continue
            return (
                code,
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""),
            )
        raise AssertionError(f"a role with no grant for the call was allowed it: {sorted(got)!r}")
    raise AssertionError("the call never answered")


def _until_allowed(fn, what: str):
    """Call ``fn`` until the granted role's session and inline policy are in effect: neither
    exposes a readiness condition, so their two codes are retried a bounded number of times."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET_IN_EFFECT or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} never ran")


def _make_role(ctx, iam, prefix: str) -> tuple[str, str]:
    """A role this account's principals may assume, with no policy; returns (name, ARN)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _assume(sts, role_arn: str) -> dict:
    """Credentials for a session of a new role, retried while its trust policy propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
    raise AssertionError("the role could not be assumed")


def _listed_ids(sar) -> set[str]:
    ids: set[str] = set()
    for page in sar.get_paginator("list_applications").paginate():
        ids.update(a["ApplicationId"] for a in page["Applications"])
    return ids


def _until_listed(ctx, sar, app_arn: str) -> set[str]:
    """ListApplications pages until they hold ``app_arn``: the list follows a create late."""
    left = ctx.time_left()
    cap = _LIST_BUDGET_S if left is None else max(10.0, min(_LIST_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        listed = _until_allowed(lambda: _listed_ids(sar), "ListApplications")
        if app_arn in listed or time.monotonic() > deadline:
            return listed
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role holding no policy is denied ListApplications and CreateApplication with 403
    AccessDeniedException and creates nothing, while a twin role granted those two actions makes
    the identical calls and is still denied GetApplication, which its policy does not grant.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sar = ctx.client("serverlessrepo")

    bare_name, bare_arn = _make_role(ctx, iam, "sim2real-xsvc-sarnone-")
    granted_name, granted_arn = _make_role(ctx, iam, "sim2real-xsvc-sargrant-")
    policy_name = "sar-publish-only"
    iam.put_role_policy(
        RoleName=granted_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _GRANTED, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda n=granted_name: iam.delete_role_policy(RoleName=n, PolicyName=policy_name),
        "NoSuchEntity",
    ))

    partition = bare_arn.split(":")[1]
    app_name = ctx.unique_name("sim2real-xsvc-sarnone-")
    app_arn = f"arn:{partition}:serverlessrepo:{ctx.region}:{ctx.account}:applications/{app_name}"
    # Registered before the first create, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(
        _teardown(lambda a=app_arn: sar.delete_application(ApplicationId=a), "NotFoundException")
    )

    def create(client):
        return client.create_application(
            Name=app_name,
            Author="sim2real-default-deny",
            Description="published by the role granted CreateApplication",
            SemanticVersion="1.0.0",
            TemplateBody=_TEMPLATE,
        )

    def expected(role: str, action: str, resource: str) -> str:
        caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
        return (
            f"User: {caller} is not authorized to perform: serverlessrepo:{action} on resource: "
            f"{resource} because no identity-based policy allows the serverlessrepo:{action} action"
        )

    bare = ctx.client("serverlessrepo", creds=_assume(sts, bare_arn))
    # Neither call names an existing application, so both are evaluated on the wildcard ARN.
    any_app = f"arn:{partition}:serverlessrepo:{ctx.region}:{ctx.account}:applications/*"
    for action, call in (
        ("ListApplications", lambda: bare.list_applications()),
        ("CreateApplication", lambda: create(bare)),
    ):
        code, status, message = _denial(call)
        assert (code, status) == ("AccessDeniedException", 403), (
            f"{action} by a role with no policy returned {code!r} ({status!r}), expected "
            f"AccessDeniedException (403)"
        )
        want = expected(bare_name, action, any_app)
        assert message == want, f"the {action} denial said {message!r}, expected {want!r}"

    code, _, message = _denial(lambda: sar.get_application(ApplicationId=app_arn))
    assert code == "NotFoundException", (
        f"reading the application after the denied create returned {code!r}, expected "
        f"NotFoundException: the denial must create nothing ({message!r})"
    )

    granted = ctx.client("serverlessrepo", creds=_assume(sts, granted_arn))
    created = _until_allowed(lambda: create(granted), "CreateApplication")
    assert created["ApplicationId"] == app_arn, (
        f"the granted create returned an id of {len(created['ApplicationId'])} characters, "
        f"not the application's ARN"
    )
    listed = _until_listed(ctx, granted, app_arn)
    assert app_arn in listed, (
        f"ListApplications by the granted role returned {len(listed)} application(s), none of "
        f"them the one it created"
    )
    owner_view = sar.get_application(ApplicationId=app_arn)
    assert (owner_view["Author"], owner_view["Version"]["SemanticVersion"]) == (
        "sim2real-default-deny", "1.0.0"
    ), (
        f"the granted role's application reads back as author {owner_view['Author']!r} version "
        f"{owner_view['Version']['SemanticVersion']!r}"
    )

    code, status, message = _denial(lambda: granted.get_application(ApplicationId=app_arn))
    assert (code, status) == ("AccessDeniedException", 403), (
        f"GetApplication, which the policy does not grant, returned {code!r} ({status!r})"
    )
    want = expected(granted_name, "GetApplication", app_arn)
    assert message == want, f"the GetApplication denial said {message!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
