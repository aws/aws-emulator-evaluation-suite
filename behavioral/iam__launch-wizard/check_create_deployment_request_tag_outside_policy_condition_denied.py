"""create-deployment-request-tag-outside-policy-condition-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-request-tag-outside-policy-condition-denied"
GROUP = "identity-policy-enforcement"
SERVICES = ["iam", "launch-wizard"]

_POLICY = "launchwizard-tagged-deployer"
_TAG_KEY = "costcenter"
_ALLOWED_VALUE = "cc-alpha"
_OTHER_VALUE = "cc-beta"
_NO_WORKLOAD = "Sim2realUnlistedWorkload"
_NO_PATTERN = "Sim2realUnlistedPattern"
_LOOKUP = ("ResourceNotFoundException",
           "The specified workload does not exist or insufficient permissions.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _make_role(ctx, iam, partition: str, prefix: str, document: str) -> tuple[str, str]:
    """A role this account may assume, carrying ``document`` inline; both are torn down."""
    role = ctx.unique_name(prefix)
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=document)
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName=_POLICY), "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of an unexpected form: {arn!r}"
    )
    return role, arn


def _session(ctx, sts, partition: str, role: str, arn: str, session: str):
    """A launch-wizard client signing as ``session`` of the role; retries while the trust propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName=session)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 10.0)
    caller = got["AssumedRoleUser"]["Arn"]
    assert caller == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}", (
        f"the assumed session's ARN has an unexpected form: {caller!r}"
    )
    creds = got["Credentials"]
    client = ctx.client("launch-wizard", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, caller


def _past_authorization(fn):
    """``fn``'s answer once the caller's new role policy is in effect: AccessDeniedException is retried."""
    pause = 2.0
    for attempt in range(10):
        try:
            return "ok", fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or attempt == 9:
                return err["Code"], err.get("Message")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    raise AssertionError("unreachable: the last attempt returns")


def _drop_deployments_named(lw, workload: str, name: str) -> None:
    """Delete any deployment of ``workload`` called ``name``: none exists unless a refusal was skipped."""
    for page in lw.get_paginator("list_deployments").paginate(
        filters=[{"name": "WORKLOAD_NAME", "values": [workload]}],
    ):
        for dep in page["deployments"]:
            if dep["name"] == name:
                _teardown(lambda i=dep["id"]: lw.delete_deployment(deploymentId=i),
                          "ResourceNotFoundException")()


def _conditional_policy() -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "launchwizard:CreateDeployment", "Resource": "*",
         "Condition": {"StringEquals": {f"aws:RequestTag/{_TAG_KEY}": _ALLOWED_VALUE}}},
        {"Effect": "Allow", "Action": "launchwizard:TagResource", "Resource": "*"},
    ]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateDeployment allowed only under an aws:RequestTag condition is refused with
    AccessDeniedException when the request tag holds another value, while the same request with the
    allowed value gets past authorization to the workload lookup.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lw_admin = ctx.client("launch-wizard")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role, role_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-lwcond-", _conditional_policy())
    name = "s2r" + "".join(ch for ch in ctx.unique_name("c") if ch.isalnum())[-7:]
    ctx.on_cleanup(lambda: _drop_deployments_named(lw_admin, _NO_WORKLOAD, name))
    lw, caller = _session(ctx, sts, partition, role, role_arn, "sim2real-tagged-deployer")

    def create(value: str):
        return lambda: lw.create_deployment(
            workloadName=_NO_WORKLOAD, deploymentPatternName=_NO_PATTERN, name=name,
            specifications={"KeyPairName": "sim2real-absent-key"}, dryRun=True,
            tags={_TAG_KEY: value},
        )

    # Positive control: the allowed tag value gets past authorization once the policy is in effect.
    allowed = _past_authorization(create(_ALLOWED_VALUE))
    assert allowed == _LOOKUP, f"CreateDeployment with the allowed tag value answered {allowed!r}"

    got = _refusal(create(_OTHER_VALUE))
    resource = f"arn:{partition}:launchwizard:{ctx.region}:{ctx.account}:deployment/*"
    assert got == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: launchwizard:CreateDeployment on resource: "
        f"{resource} because no identity-based policy allows the launchwizard:CreateDeployment action",
    ), f"CreateDeployment with a tag value outside the condition answered {got!r}"

    repeat = _refusal(create(_ALLOWED_VALUE))
    assert repeat == _LOOKUP, f"the allowed tag value answered {repeat!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
