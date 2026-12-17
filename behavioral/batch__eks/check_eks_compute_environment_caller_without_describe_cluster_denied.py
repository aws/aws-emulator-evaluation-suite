"""eks-compute-environment-caller-without-describe-cluster-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-compute-environment-caller-without-describe-cluster-denied"
GROUP = "eks-permissions"
SERVICES = ["batch", "eks"]

_POLICY = "caller-permissions"
_BASE_ACTIONS = ["batch:CreateComputeEnvironment", "batch:TagResource", "iam:PassRole"]
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_policy(iam, role, actions):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(doc))


def _assume(ctx, role_arn):
    """Session credentials for the role, retried while a new role propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="ce-caller")["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    raise AssertionError("unreachable")


def _attempt(ctx, batch, cluster_arn, group_id):
    """(code, message) of one create; an accepted create raises after scheduling its delete."""
    name = ctx.unique_name("sim2real-xsvc-caller-")
    request = {
        "computeEnvironmentName": name,
        "type": "MANAGED",
        "state": "ENABLED",
        "eksConfiguration": {"eksClusterArn": cluster_arn, "kubernetesNamespace": "sim2real-jobs"},
        "computeResources": {
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0,
            "maxvCpus": 2,
            "instanceTypes": ["m5.large"],
            "subnets": ctx.network().subnet_ids[:1],
            "securityGroupIds": [group_id],
            "instanceRole": f"{cluster_arn.split(':eks:')[0]}:iam::{ctx.account}:instance-profile/{name}",
            "ec2Configuration": [{"imageType": "EKS_AL2023"}],
        },
        "tags": {"sim2real": CHECK},
    }
    try:
        out = batch.create_compute_environment(**request)
    except ClientError as exc:
        return name, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    admin = ctx.client("batch")
    ctx.on_cleanup(lambda n=name: admin.delete_compute_environment(computeEnvironment=n))
    raise AssertionError(f"CreateComputeEnvironment for an absent cluster was accepted: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Batch looks up an EKS compute environment's cluster with the caller's own identity, so a caller
    without eks:DescribeCluster gets the EKS denial while one granted it reaches the cluster lookup.
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }

    def caller_role(prefix, actions):
        name = ctx.unique_name(prefix)
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        _put_policy(iam, name, actions)
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity")
        )
        return name, arn

    # Both callers exist before the first call, so the granted one's policy propagates meanwhile.
    denied_role, denied_arn = caller_role("sim2real-xsvc-cedeny-", _BASE_ACTIONS)
    granted_role, granted_arn = caller_role("sim2real-xsvc-ceallow-", [*_BASE_ACTIONS, "eks:DescribeCluster"])

    creds = _assume(ctx, denied_arn)
    batch = ctx.client("batch", creds=creds)
    session_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{denied_role}/ce-caller", (
        f"assumed session ARN has an unexpected form: {session_arn!r}"
    )
    absent = ctx.unique_name("sim2real-xsvc-absent-")
    cluster_arn = f"arn:{partition}:eks:{ctx.region}:{ctx.account}:cluster/{absent}"
    group_id = ctx.network().security_group_id

    def denial_head(session):
        return (
            f"User: {session} is not authorized to perform: eks:DescribeCluster on resource: "
            f"{cluster_arn} because no identity-based policy allows the eks:DescribeCluster action "
            "(Service: Eks, Status Code: 403, Request ID: "
        )

    denied_head = denial_head(session_arn)
    tail = ") (SDK Attempt Count: 1)"
    denied_name, (code, msg) = _attempt(ctx, batch, cluster_arn, group_id)
    assert code == "ClientException", f"expected ClientException for the denied caller, got {code!r}: {msg!r}"
    assert msg.startswith(denied_head) and msg.endswith(tail), (
        f"the EKS denial for the caller should surface verbatim; message was {msg!r}"
    )
    assert _REQUEST_ID.fullmatch(msg[len(denied_head):-len(tail)]), f"EKS request id malformed in {msg!r}"

    admin = ctx.client("batch")
    listed = admin.describe_compute_environments(computeEnvironments=[denied_name])["computeEnvironments"]
    assert listed == [], f"a denied create must leave no compute environment, found {listed!r}"

    pending = denial_head(f"arn:{partition}:sts::{ctx.account}:assumed-role/{granted_role}/ce-caller")
    found_head = f"No cluster found for name: {absent}. (Service: Eks, Status Code: 404, Request ID: "
    last = granted_name = None
    for attempt in range(10):
        granted = ctx.client("batch", creds=_assume(ctx, granted_arn))
        granted_name, last = _attempt(ctx, granted, cluster_arn, group_id)
        if last[1].startswith(found_head):
            break
        assert last[1].startswith(pending), f"unexpected refusal while the grant propagates: {last!r}"
        time.sleep(min(2 * 2**attempt, 60))
    code, msg = last
    assert code == "ClientException", f"with the grant expected ClientException, got {code!r}: {msg!r}"
    assert msg.startswith(found_head) and msg.endswith(tail), (
        f"with eks:DescribeCluster granted the call should reach the EKS cluster lookup; got {msg!r}"
    )
    assert _REQUEST_ID.fullmatch(msg[len(found_head):-len(tail)]), f"EKS request id malformed in {msg!r}"

    listed = admin.describe_compute_environments(computeEnvironments=[granted_name])["computeEnvironments"]
    assert listed == [], f"a create refused at the cluster lookup must leave nothing, found {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
