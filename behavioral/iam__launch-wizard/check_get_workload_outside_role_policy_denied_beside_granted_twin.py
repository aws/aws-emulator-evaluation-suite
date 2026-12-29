"""get-workload-outside-role-policy-denied-beside-granted-twin."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-workload-outside-role-policy-denied-beside-granted-twin"
GROUP = "identity-policy-enforcement"
SERVICES = ["iam", "launch-wizard"]

_POLICY = "launchwizard-catalog-reads"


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


def _allow(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed only ListWorkloads is refused GetWorkload with AccessDeniedException naming
    the action and its resource, while a twin role also allowed GetWorkload reads the workload.

    Reference: https://docs.aws.amazon.com/launchwizard/latest/userguide/launch-wizard-security.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    # Both roles exist before either is used, so their policies propagate together.
    narrow, narrow_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-lwlist-",
                                    _allow("launchwizard:ListWorkloads"))
    wide, wide_arn = _make_role(ctx, iam, partition, "sim2real-xsvc-lwget-",
                                _allow("launchwizard:ListWorkloads", "launchwizard:GetWorkload"))

    lw, caller = _session(ctx, sts, partition, narrow, narrow_arn, "sim2real-catalog-lister")
    outcome, listed = _past_authorization(lambda: lw.list_workloads(maxResults=50))
    assert outcome == "ok", f"ListWorkloads, which the role allows, was refused: {(outcome, listed)!r}"
    active = [w["workloadName"] for w in listed["workloads"] if w["status"] == "ACTIVE"]
    assert active, f"ListWorkloads returned no ACTIVE workload: {listed['workloads']!r}"
    workload = active[0]

    got = _refusal(lambda: lw.get_workload(workloadName=workload))
    resource = f"arn:{partition}:launchwizard:{ctx.region}:{ctx.account}:/getWorkload"
    assert got == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: launchwizard:GetWorkload on resource: "
        f"{resource} because no identity-based policy allows the launchwizard:GetWorkload action",
    ), f"GetWorkload outside the role's policy answered {got!r}"

    again = lw.list_workloads(maxResults=50)["workloads"]
    assert workload in {w["workloadName"] for w in again}, (
        f"ListWorkloads stopped listing {workload!r} after the refusal: {again!r}"
    )

    lw_wide, _ = _session(ctx, sts, partition, wide, wide_arn, "sim2real-catalog-reader")
    outcome, read = _past_authorization(lambda: lw_wide.get_workload(workloadName=workload))
    assert outcome == "ok", f"GetWorkload under the twin role's grant was refused: {(outcome, read)!r}"
    assert read["workload"]["workloadName"] == workload, (
        f"GetWorkload returned workloadName {read['workload']['workloadName']!r}, expected {workload!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
