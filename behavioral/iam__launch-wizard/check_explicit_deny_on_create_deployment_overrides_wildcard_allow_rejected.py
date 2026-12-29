"""explicit-deny-on-create-deployment-overrides-wildcard-allow-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-on-create-deployment-overrides-wildcard-allow-rejected"
GROUP = "identity-policy-enforcement"
SERVICES = ["iam", "launch-wizard"]

_POLICY = "launchwizard-operator"
_UNKNOWN_WORKLOAD = "Sim2realAbsentWorkload"
_UNKNOWN_PATTERN = "Sim2realAbsentPattern"
_NOT_FOUND = ("ResourceNotFoundException",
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


def _operator_policy(deny_create: bool) -> str:
    statements = [{"Effect": "Allow", "Action": "launchwizard:*", "Resource": "*"}]
    if deny_create:
        statements.append(
            {"Effect": "Deny", "Action": "launchwizard:CreateDeployment", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny on launchwizard:CreateDeployment beside an Allow of launchwizard:* refuses
    CreateDeployment with AccessDeniedException before the workload is looked up, while a twin role
    with only the Allow sends the identical request on to the lookup's ResourceNotFoundException.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lw_admin = ctx.client("launch-wizard")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    denied, denied_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-lwdeny-",
                                    _operator_policy(deny_create=True))
    allowed, allowed_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-lwallow-",
                                      _operator_policy(deny_create=False))
    name = "s2r" + "".join(ch for ch in ctx.unique_name("d") if ch.isalnum())[-7:]
    ctx.on_cleanup(lambda: _drop_deployments_named(lw_admin, _UNKNOWN_WORKLOAD, name))

    lw, caller = _session(ctx, sts, partition, denied, denied_arn, "sim2real-operator")

    def create(client):
        return lambda: client.create_deployment(
            workloadName=_UNKNOWN_WORKLOAD, deploymentPatternName=_UNKNOWN_PATTERN, name=name,
            specifications={"KeyPairName": "sim2real-absent-key"}, dryRun=True,
        )

    # Positive control: an action the wildcard allows succeeds for the denied role.
    outcome, listed = _past_authorization(lambda: lw.list_deployments(
        filters=[{"name": "WORKLOAD_NAME", "values": [_UNKNOWN_WORKLOAD]}]))
    assert outcome == "ok", f"ListDeployments under the wildcard allow was refused: {(outcome, listed)!r}"
    assert listed["deployments"] == [], (
        f"an absent workload already lists deployments: {listed['deployments']!r}"
    )

    got = _refusal(create(lw))
    resource = f"arn:{partition}:launchwizard:{ctx.region}:{ctx.account}:deployment/*"
    assert got == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: launchwizard:CreateDeployment on resource: "
        f"{resource} with an explicit deny in an identity-based policy",
    ), f"CreateDeployment under an explicit Deny answered {got!r}"

    lw_allowed, _ = _session(ctx, sts, partition, allowed, allowed_arn, "sim2real-operator")
    twin = _past_authorization(create(lw_allowed))
    assert twin == _NOT_FOUND, f"the twin role without the Deny got {twin!r} from CreateDeployment"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
