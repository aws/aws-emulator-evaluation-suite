"""add-job-flow-steps-allow-scoped-to-another-cluster-denied."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-job-flow-steps-allow-scoped-to-another-cluster-denied"
GROUP = "resource-scoped-authorization"
SERVICES = ["emr", "iam"]

_MARK = {"Key": "sim2real", "Value": "emr-cluster-scoped-steps"}
_WHO = "scoped-submitter"
#: Refusals a role or policy created moments ago returns until it propagates.
_FRESH = frozenset({"AccessDenied", "AccessDeniedException"})


def _drop(undo, *gone_codes):
    """Cleanup for undo(); any error other than the resource's own not-found codes is raised."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _no(fn):
    """The (code, message) pair fn is refused with; an accepted call raises AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {reply!r}")


def _backoff(attempt):
    time.sleep(min(2 ** attempt, 20))


def _fake_cluster(ctx, seed):
    """A well-formed cluster id that no cluster carries."""
    return "j-" + hashlib.sha256(ctx.unique_name(seed).encode()).hexdigest()[:13].upper()


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddJobFlowSteps is authorized against the cluster ARN its JobFlowId names: an Allow scoped
    to one cluster admits that cluster and refuses another with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    granted_id = _fake_cluster(ctx, "granted")
    other_id = _fake_cluster(ctx, "other")
    assert granted_id != other_id, f"the two cluster ids must differ, both are {granted_id!r}"
    arn_of = (lambda cid: f"arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}"
                          f":cluster/{cid}")

    name = ctx.unique_name("sim2real-xsvc-stepscope-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_MARK])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    expected_arn = f"arn:{partition}:iam::{ctx.account}:role/{name}"
    assert role_arn == expected_arn, (
        f"CreateRole must return the role ARN {expected_arn!r}, got {role_arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="one-cluster", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "elasticmapreduce:AddJobFlowSteps",
            "Resource": arn_of(granted_id)}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="one-cluster"),
                         "NoSuchEntity"))

    creds, last = None, None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_WHO)["Credentials"]
            break
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] not in _FRESH:
                raise
        _backoff(attempt)
    assert creds is not None, f"the scoped role could not be assumed in 10 attempts: {last!r}"
    emr = ctx.client("emr", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    who = f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/{_WHO}"
    step = [{"Name": "scoped", "ActionOnFailure": "CONTINUE",
             "HadoopJarStep": {"Jar": "command-runner.jar", "Args": ["true"]}}]
    lookup = ("ValidationException", "Specified job flow ID not valid.")

    def to(cid):
        return _no(lambda: emr.add_job_flow_steps(JobFlowId=cid, Steps=step))

    # Positive control: the granted cluster is authorized, so EMR's own lookup answers.
    got = None
    for attempt in range(10):
        got = to(granted_id)
        if got[0] not in _FRESH:
            break
        _backoff(attempt)
    assert got == lookup, f"the cluster the Allow names must pass authorization, got {got!r}"

    got = to(other_id)
    assert got == ("AccessDeniedException",
                   f"User: {who} is not authorized to perform: elasticmapreduce:AddJobFlowSteps "
                   f"on resource: {arn_of(other_id)} because no identity-based policy allows the "
                   f"elasticmapreduce:AddJobFlowSteps action"), (
        f"a cluster outside the Allow's resource must be denied, got {got!r}")

    got = to(granted_id)
    assert got == lookup, f"the granted cluster must still be authorized afterwards, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
