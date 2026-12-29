"""explicit-deny-on-workspace-arn-overrides-wildcard-allow."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "explicit-deny-on-workspace-arn-overrides-wildcard-allow"
GROUP = "authorization"
SERVICES = ["grafana", "iam"]

# Well-formed workspace ids that no CreateWorkspace in this account returns.
OPEN_ID = "g-00000000c3"
PROTECTED_ID = "g-00000000d4"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on one workspace ARN beats an Allow on every workspace for DeleteWorkspace.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    workspaces = f"arn:{partition}:grafana:{ctx.region}:{ctx.account}:/workspaces"
    protected_arn = f"{workspaces}/{PROTECTED_ID}"

    role_name = ctx.unique_name("sim2real-xsvc-gfdeny-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role_name}", role_arn

    # Allow and Deny sit in one document, so they become effective together.
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "grafana:DeleteWorkspace", "Resource": f"{workspaces}/*"},
            {"Effect": "Deny", "Action": "grafana:DeleteWorkspace", "Resource": protected_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="delete-all-but-one",
                        PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="delete-all-but-one"),
        "NoSuchEntity",
    ))

    creds = _session(ctx, role_arn)
    caller = _caller_arn(ctx, creds)
    assert caller.startswith(f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/"), caller
    restricted = ctx.client("grafana", creds=creds)

    # Control: the wildcard Allow admits a delete of any other workspace id, which is then not found.
    open_answer = _first_admitted(lambda: restricted.delete_workspace(workspaceId=OPEN_ID))
    assert open_answer == (
        "ResourceNotFoundException",
        f"Workspace with id={OPEN_ID} of account={ctx.account} does not exist.",
    ), f"delete of a workspace the Allow covers: {open_answer!r}"

    denied = _refusal(lambda: restricted.delete_workspace(workspaceId=PROTECTED_ID))
    expected = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: grafana:DeleteWorkspace on resource: "
        f"{protected_arn} with an explicit deny in an identity-based policy",
    )
    assert denied == expected, f"delete of the denied workspace: expected {expected!r}, got {denied!r}"

    # The refusal leaves the session usable: the Allow still admits the other id afterwards.
    after = _refusal(lambda: restricted.delete_workspace(workspaceId=OPEN_ID))
    assert after == open_answer, f"delete of the allowed id after the refusal: {after!r}"


def _session(ctx, role_arn):
    """Credentials for one session of role_arn; AccessDenied is retried while the trust settles."""
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="deny-check")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
    raise AssertionError("assume_role was never attempted")


def _first_admitted(fn):
    """fn()'s refusal once it is no longer the denial a not-yet-effective policy gives."""
    pause = 1.0
    answer = None
    for _ in range(10):
        answer = _refusal(fn)
        if answer[0] not in ("AccessDeniedException", "UnrecognizedClientException"):
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return answer


def _refusal(fn):
    """(code, message) of the error fn() raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _caller_arn(ctx, creds):
    """The session's ARN; a new session token can read as invalid briefly, so that code is retried."""
    sts = ctx.client("sts", creds=creds)
    pause = 1.0
    for attempt in range(10):
        try:
            return sts.get_caller_identity()["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("get_caller_identity was never attempted")


def _teardown(undo, *not_found: str):
    """Run undo(); only the named not-found codes are treated as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
