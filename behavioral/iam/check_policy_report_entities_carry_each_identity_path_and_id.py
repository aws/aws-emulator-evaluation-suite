"""policy-report-entities-carry-each-identity-path-and-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-report-entities-carry-each-identity-path-and-id"
GROUP = "access-advisor"
SERVICES = ["iam"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_SQS_ONLY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sqs:ListQueues", "Resource": "*"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _entities(ctx, iam, job_id: str, namespace: str) -> list:
    """Every EntityInfo of a finished report for ``namespace``, paged to the end."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        page = iam.get_service_last_accessed_details_with_entities(
            JobId=job_id, ServiceNamespace=namespace)
        if page["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"report still IN_PROGRESS after {budget:.0f}s")
        time.sleep(2)
    assert page["JobStatus"] == "COMPLETED", f"the policy's report ended {page['JobStatus']!r}"
    found = [d["EntityInfo"] for d in page["EntityDetailsList"]]
    while page.get("IsTruncated"):
        page = iam.get_service_last_accessed_details_with_entities(
            JobId=job_id, ServiceNamespace=namespace, Marker=page["Marker"])
        found.extend(d["EntityInfo"] for d in page["EntityDetailsList"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A managed policy's last-accessed report lists, for a service the policy grants, each
    identity it is attached to with that identity's own Arn, Id, Name, Type and non-default Path.
    """
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    user = ctx.unique_name("sim2real-pru-")
    role = ctx.unique_name("sim2real-prr-")
    policy_name = ctx.unique_name("sim2real-prp-")
    user_path = "/sim2real/operators/"
    role_path = "/sim2real/workloads/batch/"

    policy_arn = iam.create_policy(PolicyName=policy_name, PolicyDocument=_SQS_ONLY, Tags=tag)[
        "Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=policy_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    made_user = iam.create_user(UserName=user, Path=user_path, Tags=tag)["User"]
    ctx.on_cleanup(_teardown(lambda n=user: iam.delete_user(UserName=n), "NoSuchEntity"))
    made_role = iam.create_role(RoleName=role, Path=role_path, AssumeRolePolicyDocument=_TRUST,
                                Tags=tag)["Role"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))

    iam.attach_user_policy(UserName=user, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda n=user, a=policy_arn: iam.detach_user_policy(UserName=n, PolicyArn=a),
        "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda n=role, a=policy_arn: iam.detach_role_policy(RoleName=n, PolicyArn=a),
        "NoSuchEntity"))

    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:user{re.escape(user_path + user)}",
                        made_user["Arn"]), f"the user's ARN does not carry its path: {made_user['Arn']!r}"
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role{re.escape(role_path + role)}",
                        made_role["Arn"]), f"the role's ARN does not carry its path: {made_role['Arn']!r}"
    assert re.fullmatch(r"AIDA[A-Z0-9]{16,}", made_user["UserId"]), "UserId lacks the AIDA form"
    assert re.fullmatch(r"AROA[A-Z0-9]{16,}", made_role["RoleId"]), "RoleId lacks the AROA form"

    want = sorted([
        {"Arn": made_user["Arn"], "Name": user, "Type": "USER", "Id": made_user["UserId"],
         "Path": user_path},
        {"Arn": made_role["Arn"], "Name": role, "Type": "ROLE", "Id": made_role["RoleId"],
         "Path": role_path},
    ], key=lambda e: e["Arn"])
    # A report generated straight after the attachments may predate them; a fresh one follows.
    for _attempt in range(5):
        job_id = iam.generate_service_last_accessed_details(Arn=policy_arn)["JobId"]
        found = sorted(_entities(ctx, iam, job_id, "sqs"), key=lambda e: e["Arn"])
        if found == want:
            break
        time.sleep(2)
    assert found == want, f"the sqs entities were {found!r}, expected {want!r}"

    ungranted = _entities(ctx, iam, job_id, "sns")
    assert ungranted == [], f"a service the policy never grants lists entities {ungranted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
