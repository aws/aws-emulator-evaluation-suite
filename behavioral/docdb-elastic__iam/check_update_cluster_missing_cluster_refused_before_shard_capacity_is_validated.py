"""update-cluster-missing-cluster-refused-before-shard-capacity-is-validated."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-missing-cluster-refused-before-shard-capacity-is-validated"
GROUP = "precedence"
SERVICES = ["docdb-elastic", "iam"]

_POLICY = "update-one-cluster"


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


def _session_client(ctx, sts, role_arn: str, session: str):
    """A docdb-elastic client signing as ``session`` of the role, once its trust has propagated."""
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    c = out["Credentials"]
    client = ctx.client("docdb-elastic", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    return client, out["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateCluster decides IAM first, then the cluster lookup: an allowed caller naming a cluster that
    does not exist gets ResourceNotFoundException for shardCapacity 3 and 128 as for 64, and a caller
    IAM does not allow on that ARN gets AccessDeniedException for the same invalid capacity.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_docdb-elastic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    prefix = f"arn:aws:docdb-elastic:{ctx.region}:{ctx.account}:cluster/"
    allowed_arn = prefix + str(uuid.uuid4())
    other_arn = prefix + str(uuid.uuid4())

    role = ctx.unique_name("sim2real-xsvc-delcap-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form ending {role_arn.rsplit('/', 1)[-1]!r}")
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "docdb-elastic:UpdateCluster", "Resource": allowed_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    session = "capacity-order"
    scoped, session_arn = _session_client(ctx, sts, role_arn, session)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}", (
        f"the session should belong to the new role; got one ending {session_arn.rsplit('/', 1)[-1]!r}")

    not_found = ("ResourceNotFoundException", "Unable to find the cluster")
    # Control at the largest allowed value: IAM allows it and the service looks the cluster up.
    reached = ("", "")
    for attempt in range(10):
        reached = _refusal(lambda: scoped.update_cluster(clusterArn=allowed_arn, shardCapacity=64))
        if reached[0] != "AccessDeniedException" or (ctx.time_left() or 900.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 15.0))  # the role's policy has not reached the service yet
    assert reached == not_found, (
        f"shardCapacity 64 on the allowed ARN should reach the lookup and find no cluster; got {reached!r}")

    for capacity in (3, 128):
        got = _refusal(lambda v=capacity: scoped.update_cluster(clusterArn=allowed_arn, shardCapacity=v))
        assert got == not_found, (
            f"shardCapacity {capacity} on a missing cluster should be refused by the lookup; got {got!r}")

    denied = _refusal(lambda: scoped.update_cluster(clusterArn=other_arn, shardCapacity=3))
    assert denied == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: docdb-elastic:UpdateCluster on resource: "
        f"{other_arn} because no identity-based policy allows the docdb-elastic:UpdateCluster action",
    ), f"an invalid capacity on an ARN IAM does not allow should be denied by IAM; got {denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
