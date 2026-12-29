"""get-cluster-session-credentials-denied-runtime-role-explicitly-denied."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cluster-session-credentials-denied-runtime-role-explicitly-denied"
GROUP = "runtime-role-authorization"
SERVICES = ["emr", "iam"]

_LABEL = [{"Key": "sim2real", "Value": "emr-session-credentials-deny"}]
_SESSION_NAME = "credential-reader"
#: What a role trust or inline policy written moments ago answers while it propagates.
_PROPAGATING = frozenset({"AccessDenied", "AccessDeniedException"})


def _swallow_missing(undo, *codes):
    """A teardown running undo(); it returns quietly only for the resource's not-found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _rejection(fn):
    """Return the (code, message) fn is refused with; fn succeeding is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _make_role(ctx, iam, partition, prefix, principal):
    """A tagged role that principal may assume; registers its delete."""
    name = ctx.unique_name(prefix)[:64]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    expected = f"arn:{partition}:iam::{ctx.account}:role/{name}"
    assert arn == expected, f"CreateRole must return the role ARN {expected!r}, got {arn!r}"
    return name, arn


def _assume(sts, role_arn):
    """Credentials for role_arn, retried with backoff while its trust propagates."""
    last = None
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME)["Credentials"]
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] not in _PROPAGATING:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the reader role could not be assumed after 10 attempts: {last!r}")


def _past_authorization(probe):
    """probe()'s refusal once the reader's new policy is in force (bounded backoff)."""
    seen = None
    for attempt in range(10):
        seen = probe()
        if seen[0] not in _PROPAGATING:
            return seen
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the allowed runtime role is still refused after 10 attempts: {seen!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on elasticmapreduce:ExecutionRoleArn refuses GetClusterSessionCredentials for a
    matching runtime role with an explicit deny; another role, or none, is not denied by it.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-steps-runtime-roles.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    nodes = {"Service": "ec2.amazonaws.com"}
    blocked_name, blocked_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-gcsdeny-", nodes)
    _, allowed_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-gcsallow-", nodes)

    account_root = {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}
    reader_name, reader_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-gcsreader-",
                                         account_root)
    action = "elasticmapreduce:GetClusterSessionCredentials"
    iam.put_role_policy(RoleName=reader_name, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": action, "Resource": "*"},
            {"Effect": "Deny", "Action": action, "Resource": "*", "Condition": {"StringLike": {
                "elasticmapreduce:ExecutionRoleArn":
                    f"arn:{partition}:iam::{ctx.account}:role/{blocked_name}*"}}}]}))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=reader_name, PolicyName="read"), "NoSuchEntity"))

    creds = _assume(sts, reader_arn)
    emr = ctx.client("emr", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    reader_session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{reader_name}/{_SESSION_NAME}"

    # No cluster carries this id, so a request IAM admits ends at EMR's own cluster lookup.
    cluster_id = "j-" + hashlib.sha256(ctx.unique_name("gcs").encode()).hexdigest()[:13].upper()
    cluster_arn = f"arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}:cluster/{cluster_id}"
    lookup = ("InvalidRequestException", "Cluster id is not valid.")

    def with_allowed():
        return _rejection(lambda: emr.get_cluster_session_credentials(
            ClusterId=cluster_id, ExecutionRoleArn=allowed_arn))

    got = _past_authorization(with_allowed)
    assert got == lookup, f"a role the Deny does not match must reach the cluster lookup, got {got!r}"

    got = _rejection(lambda: emr.get_cluster_session_credentials(
        ClusterId=cluster_id, ExecutionRoleArn=blocked_arn))
    assert got == ("AccessDeniedException",
                   f"User: {reader_session} is not authorized to perform: {action} on resource: "
                   f"{cluster_arn} with an explicit deny in an identity-based policy"), (
        f"the runtime role the Deny matches must be refused by it, got {got!r}")

    # The condition key is absent when no role is passed, so the Deny does not apply.
    got = _rejection(lambda: emr.get_cluster_session_credentials(ClusterId=cluster_id))
    assert got == lookup, f"a request with no runtime role must pass the Deny, got {got!r}"

    got = with_allowed()
    assert got == lookup, f"the allowed runtime role must still pass authorization, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
