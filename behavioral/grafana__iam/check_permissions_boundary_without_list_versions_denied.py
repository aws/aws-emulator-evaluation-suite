"""permissions-boundary-without-list-versions-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permissions-boundary-without-list-versions-denied"
GROUP = "authorization"
SERVICES = ["grafana", "iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """``("ok", response)`` when ``fn`` succeeds, else ``(code, message)`` of its error."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    code, detail = _outcome(fn)
    if code == "ok":
        raise AssertionError(f"expected a refusal, but the call succeeded: {detail!r}")
    return code, detail


def _versions(resp) -> set:
    return set(resp["grafanaVersions"])


def _workspace_ids(client) -> list:
    """Sorted ids of every workspace ListWorkspaces pages through for ``client``."""
    ids = []
    for page in client.get_paginator("list_workspaces").paginate():
        ids.extend(w["id"] for w in page["workspaces"])
    return sorted(ids)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role whose inline policy allows grafana:ListVersions but whose permissions boundary does
    not is refused ListVersions with AccessDeniedException naming the boundary, while the action
    both allow works; removing the boundary lets ListVersions answer the account's versions.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    own = ctx.client("grafana")
    role_name = ctx.unique_name("sim2real-xsvc-gfbound-")
    boundary_name = role_name + "-boundary"

    boundary = iam.create_policy(
        PolicyName=boundary_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "grafana:ListWorkspaces", "Resource": "*"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]
    # Registered first so it runs last, once the role that uses the boundary is gone.
    ctx.on_cleanup(_teardown(
        lambda a=boundary["Arn"]: iam.delete_policy(PolicyArn=a), "NoSuchEntity"
    ))

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        PermissionsBoundary=boundary["Arn"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    read_back = iam.get_role(RoleName=role_name)["Role"].get("PermissionsBoundary", {})
    assert read_back.get("PermissionsBoundaryArn") == boundary["Arn"], (
        f"the role reads back boundary {read_back!r}, expected the policy just created"
    )

    iam.put_role_policy(
        RoleName=role_name, PolicyName="grafana-lists",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["grafana:ListWorkspaces", "grafana:ListVersions"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="grafana-lists"),
        "NoSuchEntity",
    ))

    def open_session(label):
        """A grafana client for a new session of the role, with that session's ARN."""
        for attempt in range(1, 11):
            try:
                creds = sts.assume_role(RoleArn=role["Arn"], RoleSessionName=label)
                break
            except ClientError as exc:
                # A new role's trust policy is refused until it propagates.
                if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 10:
                    raise
                time.sleep(min(2.0 * attempt, 8.0))
        arn = creds["AssumedRoleUser"]["Arn"]
        assert arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{label}", (
            f"the assumed-role ARN has an unexpected shape: {arn!r}"
        )
        client = ctx.client("grafana", creds={
            "aws_access_key_id": creds["Credentials"]["AccessKeyId"],
            "aws_secret_access_key": creds["Credentials"]["SecretAccessKey"],
            "aws_session_token": creds["Credentials"]["SessionToken"],
        })
        return client, arn

    def first_allowed(label, call):
        """The first success of ``call`` on a session opened per try, while IAM changes propagate."""
        for attempt in range(1, 11):
            client, arn = open_session(f"{label}-{attempt}")
            try:
                return client, arn, call(client)
            except ClientError as exc:
                # Retry only the refusals a policy change still propagating answers.
                code = exc.response["Error"]["Code"]
                if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 10:
                    raise
            time.sleep(min(3.0 * 2 ** (attempt - 1), 20.0))
        raise AssertionError("unreachable")

    # Positive control: the action both the policy and the boundary allow works.
    grafana, session_arn, listed = first_allowed("sim2real-bound", _workspace_ids)
    own_ids = _workspace_ids(own)
    assert listed == own_ids, (
        f"the role listed {len(listed)} workspaces, the account's own credentials {len(own_ids)}"
    )

    code, message = _refusal(lambda: grafana.list_versions())
    assert code == "AccessDeniedException", f"ListVersions outside the boundary gave {code!r}"
    expected = (
        f"User: {session_arn} is not authorized to perform: grafana:ListVersions on resource: "
        f"arn:{partition}:grafana:{ctx.region}:{ctx.account}:/versions because no permissions "
        f"boundary allows the grafana:ListVersions action"
    )
    assert message == expected, f"expected {expected!r}, got {message!r}"

    # With the boundary removed, the inline policy alone decides and the identical call works.
    iam.delete_role_permissions_boundary(RoleName=role_name)
    _, _, after = first_allowed("sim2real-unbound", lambda c: c.list_versions())
    reference = own.list_versions()
    assert _versions(after) == _versions(reference) and _versions(after), (
        f"the role listed {sorted(_versions(after))!r}, the account's own credentials "
        f"{sorted(_versions(reference))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
