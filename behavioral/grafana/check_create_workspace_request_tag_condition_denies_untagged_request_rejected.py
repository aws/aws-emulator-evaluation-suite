"""create-workspace-request-tag-condition-denies-untagged-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workspace-request-tag-condition-denies-untagged-request-rejected"
GROUP = "authorization"
SERVICES = ["grafana"]

_SESSION = "sim2real-gfn-reqtag"
# One past the 64 characters clientToken allows, so no request here can create a workspace.
_OVERLONG_TOKEN = "k" * 65


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _session_client(ctx, role_arn: str):
    """A grafana client signed by a session of ``role_arn``, retried while the role propagates."""
    sts = ctx.client("sts")
    # fixed-wait: IAM exposes no condition saying a new grant is in effect, and a refusal grafana
    # answers before it lands can be held for minutes; the bounded retries below still decide.
    time.sleep(10)
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    return ctx.client("grafana", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _workspaces(grafana) -> list:
    found, token = [], None
    while True:
        page = grafana.list_workspaces(**({"nextToken": token} if token else {}))
        found.extend(page["workspaces"])
        token = page.get("nextToken")
        if not token:
            return found


def _delete_named(grafana, name: str) -> None:
    """Delete any workspace named ``name`` and wait until it no longer lists."""
    ids = [w["id"] for w in _workspaces(grafana) if w.get("name") == name and w.get("status") != "DELETING"]
    for wid in ids:
        _teardown(lambda w=wid: grafana.delete_workspace(workspaceId=w), "ResourceNotFoundException")()
    deadline = time.monotonic() + 600.0
    while any(w.get("name") == name for w in _workspaces(grafana)):
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace {name!r} still lists 600 s after its delete")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateWorkspace allow conditioned on aws:RequestTag refuses untagged or mistagged requests
    with AccessDeniedException; the request carrying the tag passes IAM and meets the service's own
    BadRequestException for an overlong clientToken, and no workspace is created.
    """
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-gfn-reqtag-")
    team = role_name[-8:]
    workspace_name = ctx.unique_name("sim2real-gfn-reqtag-ws-")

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
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["grafana:CreateWorkspace", "grafana:TagResource"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestTag/team": team}},
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="create-tagged", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="create-tagged"),
        "NoSuchEntity",
    ))

    grafana = ctx.client("grafana")
    # Every request here must be refused; should one be accepted, its workspace is deleted.
    ctx.on_cleanup(lambda: _delete_named(grafana, workspace_name))

    client = _session_client(ctx, role["Arn"])
    request = {
        "accountAccessType": "CURRENT_ACCOUNT",
        "permissionType": "SERVICE_MANAGED",
        "authenticationProviders": ["SAML"],
        "workspaceName": workspace_name,
        "clientToken": _OVERLONG_TOKEN,
    }

    # Control: the tagged request passes IAM and is refused by the service for its clientToken.
    # A new role's policy and session can be refused while they propagate; retry those, bounded.
    delay = 1.0
    for attempt in range(10):
        tagged = _refusal(lambda: client.create_workspace(**request, tags={"team": team}))
        if tagged[0] not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert tagged == ("BadRequestException", "Invalid request body"), (
        f"the tagged request answered {tagged!r}, expected the overlong clientToken's "
        f"('BadRequestException', 'Invalid request body')"
    )

    untagged = _refusal(lambda: client.create_workspace(**request))
    expected = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION} is not authorized "
        f"to perform: grafana:CreateWorkspace on resource: arn:aws:grafana:{ctx.region}:"
        f"{ctx.account}:/workspaces because no identity-based policy allows the "
        f"grafana:CreateWorkspace action",
    )
    assert untagged == expected, f"the untagged request answered {untagged!r}, expected {expected!r}"

    # With tags in the request, the tagging action is authorized first and is the one refused.
    wrong_value = _refusal(lambda: client.create_workspace(**request, tags={"team": team + "x"}))
    expected_tagging = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION} is not authorized "
        f"to perform: grafana:TagResource on resource: arn:aws:grafana:{ctx.region}:"
        f"{ctx.account}:/workspaces because no identity-based policy allows the "
        f"grafana:TagResource action",
    )
    assert wrong_value == expected_tagging, (
        f"a request whose team tag differs answered {wrong_value!r}, expected {expected_tagging!r}"
    )

    names = {w.get("name") for w in _workspaces(grafana)}
    assert workspace_name not in names, "a refused CreateWorkspace left a workspace behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
