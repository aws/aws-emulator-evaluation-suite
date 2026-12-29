"""session-policy-without-list-versions-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-without-list-versions-denied"
GROUP = "authorization"
SERVICES = ["grafana", "sts"]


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
    """A session assumed with a session policy that allows only grafana:ListWorkspaces is refused
    ListVersions with AccessDeniedException naming the session policy, although the role allows it;
    a session of the same role assumed without a session policy lists the account's versions.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    own = ctx.client("grafana")
    role_name = ctx.unique_name("sim2real-xsvc-gfsess-")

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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]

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
    narrowing = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "grafana:ListWorkspaces", "Resource": "*"}],
    })

    def open_session(label, session_policy=None):
        """A grafana client for a new session of the role, with that session's ARN."""
        extra = {"Policy": session_policy} if session_policy else {}
        for attempt in range(1, 11):
            try:
                creds = sts.assume_role(RoleArn=role["Arn"], RoleSessionName=label, **extra)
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

    def first_allowed(label, call, session_policy=None):
        """The first success of ``call`` on a session opened per try, while IAM changes propagate."""
        for attempt in range(1, 11):
            client, arn = open_session(f"{label}-{attempt}", session_policy)
            try:
                return client, arn, call(client)
            except ClientError as exc:
                # Retry only the refusals a policy change still propagating answers.
                code = exc.response["Error"]["Code"]
                if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 10:
                    raise
            time.sleep(min(3.0 * 2 ** (attempt - 1), 20.0))
        raise AssertionError("unreachable")

    # Positive control: the action the session policy and the role both allow works.
    narrow, session_arn, listed = first_allowed(
        "sim2real-narrow", _workspace_ids, narrowing
    )
    own_ids = _workspace_ids(own)
    assert listed == own_ids, (
        f"the role listed {len(listed)} workspaces, the account's own credentials {len(own_ids)}"
    )

    code, message = _refusal(lambda: narrow.list_versions())
    assert code == "AccessDeniedException", f"ListVersions outside the session policy gave {code!r}"
    expected = (
        f"User: {session_arn} is not authorized to perform: grafana:ListVersions on resource: "
        f"arn:{partition}:grafana:{ctx.region}:{ctx.account}:/versions because no session policy "
        f"allows the grafana:ListVersions action"
    )
    assert message == expected, f"expected {expected!r}, got {message!r}"

    # A twin session of the same role without a session policy is allowed the identical call.
    _, _, full = first_allowed("sim2real-full", lambda c: c.list_versions())
    reference = own.list_versions()
    assert _versions(full) == _versions(reference) and _versions(full), (
        f"the role listed {sorted(_versions(full))!r}, the account's own credentials "
        f"{sorted(_versions(reference))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
