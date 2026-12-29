"""delete-cluster-explicit-deny-on-one-arn-rejected-beside-allow-all."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-cluster-explicit-deny-on-one-arn-rejected-beside-allow-all"
GROUP = "authorization"
SERVICES = ["docdb-elastic", "iam"]

_POLICY = "clusters-but-one-delete"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny of docdb-elastic:DeleteCluster on one cluster ARN overrides an Allow of
    docdb-elastic:* on every cluster: DeleteCluster there is AccessDeniedException, while DeleteCluster
    on another ARN and GetCluster on the denied one still reach the service (ResourceNotFoundException).

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    prefix = f"arn:aws:docdb-elastic:{ctx.region}:{ctx.account}:cluster/"
    protected_arn = prefix + str(uuid.uuid4())
    open_arn = prefix + str(uuid.uuid4())
    not_found = ("ResourceNotFoundException", "Unable to find the cluster")

    role = ctx.unique_name("sim2real-xsvc-deldeny-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form ending {role_arn.rsplit('/', 1)[-1]!r}")
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "docdb-elastic:*", "Resource": f"{prefix}*"},
            {"Effect": "Deny", "Action": "docdb-elastic:DeleteCluster", "Resource": protected_arn},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    session = "deny-one-delete"
    out = None
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)
            break
        except ClientError as exc:
            # a new role's trust policy is refused until it propagates
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert out is not None, "AssumeRole never answered"
    session_arn = out["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}", (
        f"the session should belong to the new role; got one ending {session_arn.rsplit('/', 1)[-1]!r}")
    c = out["Credentials"]
    scoped = ctx.client("docdb-elastic", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})

    # Control: the Allow reaches the service once the role's policy has propagated.
    reached = ("", "")
    for attempt in range(10):
        reached = _refusal(lambda: scoped.delete_cluster(clusterArn=open_arn))
        if reached[0] != "AccessDeniedException" or (ctx.time_left() or 900.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert reached == not_found, (
        f"DeleteCluster on an ARN only the Allow covers should reach the service; got {reached!r}")

    denied = _refusal(lambda: scoped.delete_cluster(clusterArn=protected_arn))
    assert denied == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: docdb-elastic:DeleteCluster on resource: "
        f"{protected_arn} with an explicit deny in an identity-based policy",
    ), f"the explicit Deny should override the Allow for DeleteCluster; got {denied!r}"

    read = _refusal(lambda: scoped.get_cluster(clusterArn=protected_arn))
    assert read == not_found, (
        f"the Deny names only DeleteCluster, so GetCluster on the same ARN should reach the service; "
        f"got {read!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
