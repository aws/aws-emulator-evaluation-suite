"""update-cluster-role-scoped-to-one-cluster-arn-rejected-on-another."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-role-scoped-to-one-cluster-arn-rejected-on-another"
GROUP = "authorization"
SERVICES = ["docdb-elastic", "iam"]

_POLICY = "update-named-cluster"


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


def _scoped_role(ctx, iam, label: str, cluster_arn: str) -> str:
    """A new role of this account allowed docdb-elastic:UpdateCluster on ``cluster_arn`` only."""
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "docdb-elastic:UpdateCluster", "Resource": cluster_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName=_POLICY), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned an ARN of an unexpected form ending {arn.rsplit('/', 1)[-1]!r}")
    return arn


def _session(ctx, sts, role_arn: str, name: str):
    """A docdb-elastic client signing as session ``name`` of the role, and that session's ARN."""
    out = None
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=name, DurationSeconds=900)
            break
        except ClientError as exc:
            # a new role's trust policy is refused until it propagates
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert out is not None, "AssumeRole never answered"
    role_name = role_arn.rsplit("/", 1)[-1]
    session_arn = out["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{name}", (
        f"the session should belong to its role; got one ending {session_arn.rsplit('/', 1)[-1]!r}")
    c = out["Credentials"]
    client = ctx.client("docdb-elastic", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    return client, session_arn


def _first_answer(ctx, fn, what: str) -> tuple[str, str]:
    """The refusal ``fn`` raises once its role's policy has reached the service."""
    got = ("", "")
    for attempt in range(10):
        got = _refusal(fn)
        if got[0] != "AccessDeniedException":
            return got
        if (ctx.time_left() or 900.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"{what}: the role's grant never took effect; still refused with {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IAM authorizes UpdateCluster against the cluster ARN in its path: a role allowed on one ARN
    reaches the service there (ResourceNotFoundException) and is refused AccessDeniedException on
    another, which a twin role allowed on that second ARN reaches.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_docdb-elastic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lease_docdb = ctx.client("docdb-elastic")

    prefix = f"arn:aws:docdb-elastic:{ctx.region}:{ctx.account}:cluster/"
    granted_arn = prefix + str(uuid.uuid4())
    other_arn = prefix + str(uuid.uuid4())
    not_found = ("ResourceNotFoundException", "Unable to find the cluster")

    scoped_role = _scoped_role(ctx, iam, "delupd", granted_arn)
    twin_role = _scoped_role(ctx, iam, "deltwin", other_arn)
    scoped, scoped_session = _session(ctx, sts, scoped_role, "scoped-update")
    twin, _ = _session(ctx, sts, twin_role, "twin-update")

    reached = _first_answer(
        ctx, lambda: scoped.update_cluster(clusterArn=granted_arn, shardCapacity=4), "granted ARN")
    assert reached == not_found, (
        f"UpdateCluster on the granted ARN should reach the service and find no cluster; got {reached!r}")

    denied = _refusal(lambda: scoped.update_cluster(clusterArn=other_arn, shardCapacity=4))
    assert denied == (
        "AccessDeniedException",
        f"User: {scoped_session} is not authorized to perform: docdb-elastic:UpdateCluster on resource: "
        f"{other_arn} because no identity-based policy allows the docdb-elastic:UpdateCluster action",
    ), f"UpdateCluster on an ARN the policy does not name should be denied by IAM; got {denied!r}"

    absent = _refusal(lambda: lease_docdb.get_cluster(clusterArn=other_arn))
    assert absent == not_found, f"the refused ARN should still name no cluster; got {absent!r}"

    twin_reached = _first_answer(
        ctx, lambda: twin.update_cluster(clusterArn=other_arn, shardCapacity=4), "twin role")
    assert twin_reached == not_found, (
        f"the identical call from a role allowed on that ARN should reach the service; got {twin_reached!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
