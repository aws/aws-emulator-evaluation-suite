"""describe-workspace-outside-policy-resource-denied."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-workspace-outside-policy-resource-denied"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _workspace_id(seed: str) -> str:
    """A well-formed workspace id derived from this run's unique name; no such workspace exists."""
    return "g-" + hashlib.sha256(seed.encode()).hexdigest()[:10]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed grafana:DescribeWorkspace on one workspace ARN gets AccessDeniedException for
    another workspace id, while the allowed id reaches the service and answers
    ResourceNotFoundException; widening the policy's Resource lets the second id through.

    Reference: https://docs.aws.amazon.com/grafana/latest/userguide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-xsvc-gfscope-")
    allowed_id = _workspace_id(role_name + "/allowed")
    other_id = _workspace_id(role_name + "/other")
    assert allowed_id != other_id, f"the two derived ids collided: {allowed_id!r}"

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
    arn_base = f"arn:{partition}:grafana:{ctx.region}:{ctx.account}:/workspaces/"

    def scoped_policy(ids):
        return json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "grafana:DescribeWorkspace",
                "Resource": [arn_base + i for i in ids],
            }],
        })

    iam.put_role_policy(
        RoleName=role_name, PolicyName="describe-one", PolicyDocument=scoped_policy([allowed_id])
    )
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="describe-one"),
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

    def denied(outcome):
        return outcome[0] in ("AccessDeniedException", "UnrecognizedClientException")

    def first_authorized(label, call):
        """The first answer of ``call`` that is not a refusal still waiting on a policy change;
        each try uses a session opened after the change, so no earlier decision is reused."""
        for attempt in range(1, 11):
            client, arn = open_session(f"{label}-{attempt}")
            outcome = _refusal(lambda c=client: call(c))
            if not denied(outcome) or attempt == 10:
                return client, arn, outcome
            time.sleep(min(3.0 * 2 ** (attempt - 1), 20.0))
        raise AssertionError("unreachable")

    # The id the policy names passes authorization and reaches the workspace lookup.
    grafana, session_arn, (code, message) = first_authorized(
        "sim2real-scope", lambda c: c.describe_workspace(workspaceId=allowed_id)
    )
    assert code == "ResourceNotFoundException", (
        f"describing the policy's own workspace id gave {code!r}: {message!r}"
    )
    expected_missing = f"Workspace with id={allowed_id} of account={ctx.account} does not exist."
    assert message == expected_missing, f"expected {expected_missing!r}, got {message!r}"

    # Any other id is outside the policy's Resource and is refused before the lookup.
    code, message = _refusal(lambda: grafana.describe_workspace(workspaceId=other_id))
    assert code == "AccessDeniedException", f"describing an id outside the policy gave {code!r}"
    expected_denied = (
        f"User: {session_arn} is not authorized to perform: grafana:DescribeWorkspace on resource: "
        f"{arn_base}{other_id} because no identity-based policy allows the "
        f"grafana:DescribeWorkspace action"
    )
    assert message == expected_denied, f"expected {expected_denied!r}, got {message!r}"

    # Naming the second ARN in the policy lets the identical call through to the lookup.
    iam.put_role_policy(
        RoleName=role_name, PolicyName="describe-one",
        PolicyDocument=scoped_policy([allowed_id, other_id]),
    )
    _, _, (code, message) = first_authorized(
        "sim2real-widened", lambda c: c.describe_workspace(workspaceId=other_id)
    )
    assert code == "ResourceNotFoundException", (
        f"after widening the policy, describing the second id still gave {code!r}: {message!r}"
    )
    expected_missing = f"Workspace with id={other_id} of account={ctx.account} does not exist."
    assert message == expected_missing, f"expected {expected_missing!r}, got {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
