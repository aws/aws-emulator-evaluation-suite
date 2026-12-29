"""add-job-flow-steps-execution-role-outside-condition-denied."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-job-flow-steps-execution-role-outside-condition-denied"
GROUP = "runtime-role-authorization"
SERVICES = ["emr", "iam"]

_TAG = {"Key": "sim2real", "Value": "emr-runtime-role-condition"}
_SESSION = "step-submitter"
#: Codes a just-written role trust or inline policy answers with until it reaches every reader.
_NOT_YET = frozenset({"AccessDenied", "AccessDeniedException"})


def _teardown(undo, *not_found):
    """Cleanup calling undo(); only the resource's own not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return call


def _refused(fn):
    """(code, message) of the ClientError fn raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, AWS answered {answer!r}")


def _role(ctx, iam, partition, prefix, trust):
    """A tagged role with the given trust document; its delete is registered at once."""
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    expected = f"arn:{partition}:iam::{ctx.account}:role/{name}"
    assert arn == expected, f"CreateRole must return the role ARN {expected!r}, got {arn!r}"
    return name, arn


def _settled(fn, what):
    """fn(), retried with backoff while a new role or policy answers an access refusal."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] not in _NOT_YET:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what}: still refused after 10 attempts, last {last!r}")


def _refusal_once_settled(probe, what):
    """probe()'s (code, message), re-sent with backoff while the new policy still refuses access."""
    got = None
    for attempt in range(10):
        got = probe()
        if got[0] not in _NOT_YET:
            return got
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what}: still refused after 10 attempts, last {got!r}")


def _step(name):
    return {"Name": name, "ActionOnFailure": "CONTINUE",
            "HadoopJarStep": {"Jar": "command-runner.jar", "Args": ["true"]}}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Allow conditioned on elasticmapreduce:ExecutionRoleArn admits AddJobFlowSteps only with
    that runtime role: another role or no role is refused with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-steps-runtime-roles.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    runtime_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    _, permitted_arn = _role(ctx, iam, partition, "sim2real-xsvc-rtok-", runtime_trust)
    _, other_arn = _role(ctx, iam, partition, "sim2real-xsvc-rtno-", runtime_trust)

    caller_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller_name, caller_arn = _role(ctx, iam, partition, "sim2real-xsvc-rtcaller-", caller_trust)
    iam.put_role_policy(RoleName=caller_name, PolicyName="submit", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "elasticmapreduce:AddJobFlowSteps", "Resource": "*",
            "Condition": {"StringEquals": {"elasticmapreduce:ExecutionRoleArn": permitted_arn}}}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=caller_name,
                                                            PolicyName="submit"), "NoSuchEntity"))

    issued = _settled(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=_SESSION),
                      "assuming the submitter role")["Credentials"]
    emr = ctx.client("emr", creds={
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"]})
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"

    # A cluster id no cluster carries: the request is authorized first, then looked up.
    cluster_id = "j-" + hashlib.sha256(ctx.unique_name("c").encode()).hexdigest()[:13].upper()
    cluster_arn = f"arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}:cluster/{cluster_id}"
    not_found = ("ValidationException", "Specified job flow ID not valid.")

    # Positive control: the permitted runtime role passes authorization and reaches the lookup.
    def permitted():
        return _refused(lambda: emr.add_job_flow_steps(
            JobFlowId=cluster_id, Steps=[_step("permitted")], ExecutionRoleArn=permitted_arn))

    got = _refusal_once_settled(permitted, "AddJobFlowSteps with the permitted runtime role")
    assert got == not_found, (
        f"the permitted runtime role must pass authorization and meet the cluster lookup, got {got!r}")

    denied = ("AccessDeniedException",
              f"User: {session_arn} is not authorized to perform: "
              f"elasticmapreduce:AddJobFlowSteps on resource: {cluster_arn} "
              f"because no identity-based policy allows the elasticmapreduce:AddJobFlowSteps action")
    got = _refused(lambda: emr.add_job_flow_steps(
        JobFlowId=cluster_id, Steps=[_step("other")], ExecutionRoleArn=other_arn))
    assert got == denied, f"a runtime role outside the condition must be denied, got {got!r}"

    got = _refused(lambda: emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[_step("none")]))
    assert got == denied, f"a request with no runtime role must be denied, got {got!r}"

    # The identical permitted request still passes: the refusals were the condition alone.
    got = permitted()
    assert got == not_found, f"the permitted runtime role must still be authorized, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
