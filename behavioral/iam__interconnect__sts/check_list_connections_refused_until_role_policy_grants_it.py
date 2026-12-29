"""list-connections-refused-until-role-policy-grants-it."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-connections-refused-until-role-policy-grants-it"
GROUP = "authorization"
SERVICES = ["iam", "interconnect", "sts"]

_POLICY = "interconnect-reader"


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


def _while_denied(call, what: str, denied_code: str):
    """Call until IAM stops refusing with ``denied_code``: a policy change reaches STS late."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied_code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} was still refused after 10 attempts")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(client, op: str, key: str, field: str) -> list[str]:
    """Every ``field`` across all pages of ``op``."""
    return sorted(item[field] for page in client.get_paginator(op).paginate() for item in page[key])


def _policy(actions: list[str]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": "*"}]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed only interconnect:ListEnvironments is refused ListConnections with
    AccessDeniedException naming its session; once the role policy adds the action, the same
    session's ListConnections is no longer refused.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_interconnect.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ic = ctx.client("interconnect")

    name = ctx.unique_name("sim2real-xsvc-icl-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"CreateRole should return the role's ARN in this account; got {role_arn!r}")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY,
                        PolicyDocument=_policy(["interconnect:ListEnvironments"]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity"))

    session = _while_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="connection-reader",
                                DurationSeconds=900),
        "AssumeRole", "AccessDenied")
    c = session["Credentials"]
    as_role = ctx.client("interconnect", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    session_arn = session["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(name)}/connection-reader",
        session_arn), f"AssumeRole should name the role and session; got {session_arn!r}"

    own_ids = _listed(ic, "list_environments", "environments", "environmentId")
    role_ids = _while_denied(
        lambda: _listed(as_role, "list_environments", "environments", "environmentId"),
        "ListEnvironments as the role", "AccessDeniedException")
    assert own_ids and role_ids == own_ids, (
        f"the granted ListEnvironments should list what the account lists; "
        f"role saw {role_ids!r}, account saw {own_ids!r}")

    denied = _refusal(as_role.list_connections)
    assert denied == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: interconnect:ListConnections "
        "because no identity-based policy allows the interconnect:ListConnections action",
    ), f"ListConnections without a grant should be refused naming the session; got {denied!r}"

    iam.put_role_policy(
        RoleName=name, PolicyName=_POLICY,
        PolicyDocument=_policy(["interconnect:ListEnvironments", "interconnect:ListConnections"]))
    stored = iam.get_role_policy(RoleName=name, PolicyName=_POLICY)["PolicyDocument"]
    assert stored["Statement"][0]["Action"] == [
        "interconnect:ListEnvironments", "interconnect:ListConnections"], (
        f"the role policy should now hold both actions; got {stored!r}")

    role_conns = _while_denied(
        lambda: _listed(as_role, "list_connections", "connections", "id"),
        "ListConnections after the grant", "AccessDeniedException")
    own_conns = _listed(ic, "list_connections", "connections", "id")
    assert role_conns == own_conns, (
        f"the granted ListConnections should be admitted and match the account's; role saw "
        f"{len(role_conns)} connection(s), account saw {len(own_conns)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
