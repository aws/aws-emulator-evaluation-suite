"""project-create-denied-by-role-policy-then-creator-listed-as-owner-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-create-denied-by-role-policy-then-creator-listed-as-owner-rejected"
GROUP = "permission-chain"
SERVICES = ["datazone", "iam", "sts"]

_READS = ["datazone:GetDomain", "datazone:ListProjects", "datazone:ListProjectMemberships"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-dzrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _delete_domain_and_wait(dz, domain_id: str) -> None:
    """Delete the domain and wait until it no longer resolves, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 600
    while True:
        listed = {d["id"]: d["status"] for page in dz.get_paginator("list_domains").paginate()
                  for d in page["items"]}
        status = listed.get(domain_id, "DELETED")
        if status == "DELETED":
            return
        if status == "DELETION_FAILED":
            raise AssertionError(f"domain deletion ended in {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after 600 s of deletion")
        time.sleep(2)


def _domain(ctx, dz, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-dz-")
    created = None
    # The execution role is new; DataZone refuses it until IAM has propagated it.
    for attempt in range(10):
        try:
            created = dz.create_domain(name=name, domainExecutionRole=role_arn,
                                       tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    domain_id = created["id"]
    assert re.fullmatch(r"dzd[-_][a-zA-Z0-9_-]{1,36}", domain_id), f"domain id has shape {domain_id!r}"
    ctx.on_cleanup(lambda d=domain_id: _delete_domain_and_wait(dz, d))
    deadline = time.monotonic() + _left(ctx, 600.0)
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _caller_role(ctx, iam) -> tuple[str, str]:
    """A role this account's principals may assume, allowed only the DataZone reads in ``_READS``."""
    name = ctx.unique_name("sim2real-xsvc-dzcaller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{_partition(ctx)}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _set_actions(iam, name, _READS)
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="datazone"),
                             "NoSuchEntity"))
    return name, arn


def _partition(ctx) -> str:
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _set_actions(iam, role: str, actions: list[str]) -> None:
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="datazone", PolicyDocument=json.dumps(doc))


def _as_role(ctx, role_arn: str):
    """A DataZone client signed as a session of ``role_arn``, and that session's ARN."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-dz-caller")
            break
        except ClientError as exc:
            # A new role's trust policy is not assumable until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    c = got["Credentials"]
    client = ctx.client("datazone", creds={"aws_access_key_id": c["AccessKeyId"],
                                           "aws_secret_access_key": c["SecretAccessKey"],
                                           "aws_session_token": c["SessionToken"]})
    return client, got["AssumedRoleUser"]["Arn"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _delete_project(as_role, domain_id: str, project_id: str) -> None:
    """Delete the project as its owner; the widened role policy may still be propagating."""
    for attempt in range(10):
        try:
            as_role.delete_project(domainIdentifier=domain_id, identifier=project_id,
                                   skipDeletionCheck=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _named(dz, domain_id: str, name: str) -> list[str]:
    pages = dz.get_paginator("list_projects").paginate(domainIdentifier=domain_id, name=name)
    return [p["id"] for page in pages for p in page["items"] if p["name"] == name]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject from a role whose policy lacks datazone:CreateProject is AccessDenied and
    creates nothing; once allowed, the same call succeeds and that role is the project's owner.

    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/security-authorization.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")

    exec_role = _execution_role(ctx, iam)
    domain_id = _domain(ctx, dz, exec_role)
    role_name, role_arn = _caller_role(ctx, iam)
    as_role, session_arn = _as_role(ctx, role_arn)
    assert re.fullmatch(rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/sim2real-dz-caller",
                        session_arn), f"assumed-role session ARN has shape {session_arn!r}"

    seen = as_role.get_domain(identifier=domain_id)
    assert seen["id"] == domain_id, "the role's allowed GetDomain did not read the check's domain"
    domain_arn = seen["arn"]
    assert re.fullmatch(rf"arn:[^:]+:datazone:{re.escape(ctx.region)}:{ctx.account}:domain/{re.escape(domain_id)}",
                        domain_arn), f"domain ARN has shape {domain_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-dzproj-")
    code, message = _refusal(lambda: as_role.create_project(domainIdentifier=domain_id, name=name))
    expected = (f"User: {session_arn} is not authorized to perform: datazone:CreateProject on resource: "
                f"{domain_arn} because no identity-based policy allows the datazone:CreateProject action")
    assert (code, message) == ("AccessDeniedException", expected), (
        f"CreateProject without the IAM action answered {code!r} with {message!r}"
    )
    assert _named(as_role, domain_id, name) == [], "the refused CreateProject still created a project"

    _set_actions(iam, role_name, _READS + ["datazone:CreateProject", "datazone:DeleteProject"])
    created = None
    for attempt in range(10):
        # A fresh session per attempt: the widened role policy takes effect once IAM propagates it.
        as_role, _ = _as_role(ctx, role_arn)
        try:
            created = as_role.create_project(domainIdentifier=domain_id, name=name)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    project_id = created["id"]
    ctx.on_cleanup(lambda p=project_id: _delete_project(as_role, domain_id, p))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", project_id), f"project id has shape {project_id!r}"
    deadline = time.monotonic() + _left(ctx, 90.0)
    listed = _named(as_role, domain_id, name)
    while listed != [project_id] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _named(as_role, domain_id, name)
    assert listed == [project_id], f"the allowed CreateProject is listed by name {len(listed)} time(s)"

    profile = dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=role_arn)
    assert profile["type"] == "IAM", f"the role's user profile has type {profile['type']!r}"
    assert profile["details"]["iam"]["arn"] == role_arn, "the user profile does not name the role"
    members = [m for page in as_role.get_paginator("list_project_memberships").paginate(
        domainIdentifier=domain_id, projectIdentifier=project_id) for m in page["members"]]
    owners = [m for m in members if m["designation"] == "PROJECT_OWNER"]
    assert [m["memberDetails"].get("user", {}).get("userId") for m in owners] == [profile["id"]], (
        f"expected the creating role's profile as the one PROJECT_OWNER; {len(owners)} owner(s) of "
        f"{len(members)} member(s), designations {sorted(m['designation'] for m in members)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
