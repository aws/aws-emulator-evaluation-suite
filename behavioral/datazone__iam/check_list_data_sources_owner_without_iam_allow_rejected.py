"""list-data-sources-owner-without-iam-allow-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-sources-owner-without-iam-allow-rejected"
GROUP = "authorization"
SERVICES = ["datazone", "iam"]

_DOMAIN_RE = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_ENTITY_RE = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")
_LABEL = {"sim2real": CHECK}
_OUTSIDER_ACTIONS = [
    "datazone:GetProject",
    "datazone:UpdateProject",
    "datazone:ListDataSources",
    "datazone:GetDataSource",
]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DataSource APIs are authorized by IAM alone: a project owner without IAM allow is refused
    ListDataSources, while a role that is no project member but holds the IAM grant is admitted.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _v2_domain(ctx, dz, iam)
    project_id = _project(ctx, dz, domain_id)
    owner_name, owner_arn = _role(ctx, iam, ["datazone:GetProject"])
    _, outsider_arn = _role(ctx, iam, _OUTSIDER_ACTIONS)
    owner_profile = _profile(dz, domain_id, owner_arn)
    outsider_profile = _profile(dz, domain_id, outsider_arn)
    _membership(ctx, dz, domain_id, project_id, owner_profile, "PROJECT_OWNER")
    members = dz.list_project_memberships(
        domainIdentifier=domain_id, projectIdentifier=project_id)["members"]
    ids = {m["memberDetails"].get("user", {}).get("userId"): m["designation"] for m in members}
    assert ids.get(owner_profile) == "PROJECT_OWNER", f"owner role designation {ids.get(owner_profile)!r}"
    assert outsider_profile not in ids, f"the outsider role is a project member: {ids!r}"

    owner = _assumed_datazone(ctx, owner_arn)
    outsider = _assumed_datazone(ctx, outsider_arn)
    # GetProject is in both inline policies, so its admission shows each policy is in force.
    for client in (owner, outsider):
        got = _retry_denied(lambda c=client: c.get_project(
            domainIdentifier=domain_id, identifier=project_id))
        assert got["id"] == project_id, f"GetProject returned project {got['id']!r}"

    listed = outsider.list_data_sources(domainIdentifier=domain_id, projectIdentifier=project_id)
    assert listed["items"] == [], f"the new project lists data sources {listed['items']!r}"
    missing = ctx.unique_name("ds")[:36]
    got = _err(lambda: outsider.get_data_source(domainIdentifier=domain_id, identifier=missing))
    assert got == ("ResourceNotFoundException",
                   f"The DataSource doesn't exist with dataSourceId={missing}."), (
        f"the outsider's GetDataSource of an unknown id answered {got!r}"
    )
    # The same outsider is refused by the project designation layer for a project action.
    got = _err(lambda: outsider.update_project(
        domainIdentifier=domain_id, identifier=project_id, description="outsider edit"))
    assert got == ("AccessDeniedException",
                   "User is not permitted to perform operation: UpdateProject"), (
        f"the outsider's UpdateProject answered {got!r}"
    )

    got = _err(lambda: owner.list_data_sources(
        domainIdentifier=domain_id, projectIdentifier=project_id))
    partition = owner_arn.split(":")[1]
    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{owner_name}/datazone-caller is "
        f"not authorized to perform: datazone:ListDataSources on resource: "
        f"arn:{partition}:datazone:{ctx.region}:{ctx.account}:domain/{domain_id} because no "
        f"identity-based policy allows the datazone:ListDataSources action"
    )
    assert got == ("AccessDeniedException", expected), (
        f"the owner's ListDataSources without an IAM grant answered {got!r}"
    )


def _membership(ctx, dz, domain_id, project_id, profile_id, designation, custom_id=None):
    """Add ``profile_id`` to the project under ``designation``; removed at the end."""
    extra = {"userCreatedDesignationId": custom_id} if custom_id else {}
    dz.create_project_membership(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        member={"userIdentifier": profile_id}, designation=designation, **extra,
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project_membership(
            domainIdentifier=domain_id, projectIdentifier=project_id,
            member={"userIdentifier": profile_id},
        ),
        "ResourceNotFoundException",
    ))


def _profile(dz, domain_id, role_arn):
    """The domain user profile of an IAM role; DataZone removes it with the domain."""
    profile_id = dz.create_user_profile(
        domainIdentifier=domain_id, userIdentifier=role_arn, userType="IAM_ROLE"
    )["id"]
    assert isinstance(profile_id, str) and _ENTITY_RE.fullmatch(profile_id), (
        f"CreateUserProfile returned id {profile_id!r}"
    )
    return profile_id


def _err(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _teardown(undo, *not_found):
    """A cleanup where only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done`` holds, inside the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    left = cap_s if left is None else left
    budget = max(10.0, min(cap_s, left - 20.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _retry_denied(fn):
    """Call ``fn``, retrying an AccessDeniedException while a new role's grants propagate."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 12))
    return None


def _service_role(ctx, iam, prefix):
    """A role DataZone assumes for the domain, deleted once the domain is gone."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _v2_domain(ctx, dz, iam):
    """An AVAILABLE V2 domain without single sign-on; its teardown waits until it is gone."""
    execution = _service_role(ctx, iam, "sim2real-xsvc-dzexec-")
    service = _service_role(ctx, iam, "sim2real-xsvc-dzsvc-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=ctx.unique_name("sim2real-xsvc-dz-"), domainExecutionRole=execution,
                serviceRole=service, domainVersion="V2", singleSignOn={"type": "DISABLED"},
                tags=_LABEL,
            )
            break
        except ClientError as exc:
            # The new roles are not assumable by DataZone until IAM propagates them.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]

    def drop():
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
        _until(ctx, lambda: _refused_or_gone(lambda: dz.get_domain(identifier=domain_id)),
               bool, f"domain {domain_id} deleted", cap_s=150.0)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    assert _DOMAIN_RE.fullmatch(domain_id), f"CreateDomain id {domain_id!r}"
    status = _until(ctx, lambda: dz.get_domain(identifier=domain_id)["status"],
                    lambda s: s in ("AVAILABLE", "CREATION_FAILED"), "domain settled")
    assert status == "AVAILABLE", f"domain status {status!r}"
    return domain_id


def _refused_or_gone(read) -> bool:
    """True once ``read`` answers not-found (or access denied, as a deleted domain does)."""
    try:
        got = read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
            return True
        raise
    return got.get("status") == "DELETED"


def _project(ctx, dz, domain_id):
    """A project on an environment-free project profile, both deleted at the end."""
    profile_id = dz.create_project_profile(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-xsvc-prof-"), status="ENABLED"
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project_profile(domainIdentifier=domain_id, identifier=profile_id),
        "ResourceNotFoundException",
    ))
    name = ctx.unique_name("sim2real-xsvc-proj-")
    project_id = None
    for attempt in range(8):
        try:
            project_id = dz.create_project(
                domainIdentifier=domain_id, projectProfileId=profile_id, name=name)["id"]
            break
        except ClientError as exc:
            # DataZone assumes the domain execution role here; its trust may still be propagating.
            denied = exc.response["Error"]["Code"] == "AccessDeniedException"
            if not denied or "sts:AssumeRole" not in str(exc) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    def drop():
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id)
        _until(ctx, lambda: _refused_or_gone(
            lambda: dz.get_project(domainIdentifier=domain_id, identifier=project_id)),
            bool, f"project {project_id} deleted", cap_s=120.0)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    assert _ENTITY_RE.fullmatch(project_id), f"CreateProject id {project_id!r}"
    deployed = _until(
        ctx, lambda: dz.get_project(domainIdentifier=domain_id, identifier=project_id)
        .get("environmentDeploymentDetails", {}).get("overallDeploymentStatus"),
        lambda s: s in ("SUCCESSFUL", "FAILED_VALIDATION", "FAILED_DEPLOYMENT"), "project deployed")
    assert deployed == "SUCCESSFUL", f"project deployment status {deployed!r}"
    return project_id


def _role(ctx, iam, actions):
    """An assumable role whose inline policy allows ``actions``; the policy goes before the role."""
    name = ctx.unique_name("sim2real-xsvc-dzusr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{_partition(ctx)}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="datazone-caller", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="datazone-caller"), "NoSuchEntity"))
    return name, arn


def _partition(ctx):
    """The partition of the calling identity, read from its ARN."""
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _assumed_datazone(ctx, role_arn):
    """A DataZone client signed with a session of ``role_arn``."""
    sts = ctx.client("sts")
    got = None
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="datazone-caller")["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy is honoured only after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 12))
    return ctx.client("datazone", creds={
        "aws_access_key_id": got["AccessKeyId"],
        "aws_secret_access_key": got["SecretAccessKey"],
        "aws_session_token": got["SessionToken"],
    })


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
