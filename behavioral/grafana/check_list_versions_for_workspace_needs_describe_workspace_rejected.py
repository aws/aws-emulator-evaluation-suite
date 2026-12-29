"""list-versions-for-workspace-needs-describe-workspace-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-versions-for-workspace-needs-describe-workspace-rejected"
GROUP = "authorization"
SERVICES = ["grafana"]

_SESSION = "sim2real-gfn-versions"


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


def _until_not(fn, codes):
    """Call ``fn`` until it is answered by something other than ``codes``; bounded backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return None, fn()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if got[0] not in codes or attempt == 9:
                return got, None
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _role(ctx, iam, name: str, actions: list) -> str:
    """A role this account may assume, allowed exactly ``actions`` on every resource."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="grafana-read", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grafana-read"),
        "NoSuchEntity",
    ))
    return arn


def _listed(client) -> list:
    """The versions ListVersions returns once the caller's new grant is in effect."""
    err, listed = _until_not(client.list_versions, ("AccessDeniedException", "UnrecognizedClientException"))
    assert err is None, f"ListVersions without a workspace was refused: {err!r}"
    versions = listed["grafanaVersions"]
    assert versions and all(isinstance(v, str) and v for v in versions), (
        f"ListVersions returned no version strings: {versions!r}"
    )
    return versions


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListVersions naming a workspaceId also authorizes grafana:DescribeWorkspace: a principal allowed
    only grafana:ListVersions is refused with AccessDeniedException, while a twin also allowed
    DescribeWorkspace passes IAM and reaches ResourceNotFoundException for the unknown workspace.
    """
    iam = ctx.client("iam")
    narrow_name = ctx.unique_name("sim2real-gfn-vers-")
    broad_name = ctx.unique_name("sim2real-gfn-versd-")
    workspace_id = "g-" + hashlib.sha256(narrow_name.encode()).hexdigest()[:10]
    workspace_arn = f"arn:aws:grafana:{ctx.region}:{ctx.account}:/workspaces/{workspace_id}"

    narrow = _session_client(ctx, _role(ctx, iam, narrow_name, ["grafana:ListVersions"]))
    broad = _session_client(
        ctx, _role(ctx, iam, broad_name, ["grafana:ListVersions", "grafana:DescribeWorkspace"])
    )

    # Controls: with no workspace named, grafana:ListVersions alone is enough for both roles, and
    # both see the same version catalogue.
    narrow_versions = _listed(narrow)
    broad_versions = _listed(broad)
    assert set(narrow_versions) == set(broad_versions), (
        f"the two roles listed different versions: {narrow_versions!r} vs {broad_versions!r}"
    )

    denied = _refusal(lambda: narrow.list_versions(workspaceId=workspace_id))
    expected_denied = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{narrow_name}/{_SESSION} is not authorized "
        f"to perform: grafana:DescribeWorkspace on resource: {workspace_arn} because no "
        f"identity-based policy allows the grafana:DescribeWorkspace action",
    )
    assert denied == expected_denied, (
        f"ListVersions naming a workspace answered {denied!r}, expected {expected_denied!r}"
    )

    got, unexpected = _until_not(
        lambda: broad.list_versions(workspaceId=workspace_id), ("AccessDeniedException",)
    )
    assert unexpected is None, f"ListVersions for a never-created workspace succeeded: {unexpected!r}"
    expected_nf = (
        "ResourceNotFoundException",
        f"Workspace with id={workspace_id} of account={ctx.account} does not exist.",
    )
    assert got == expected_nf, (
        f"the role also allowed DescribeWorkspace answered {got!r}, expected {expected_nf!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
