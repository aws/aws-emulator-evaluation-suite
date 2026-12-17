"""project-profile-update-then-delete-round-trip."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-profile-update-then-delete-round-trip"
GROUP = "project-profiles"
SERVICES = ["datazone"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }
    ],
}
_PROFILE_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")
_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_UNIT_ID = re.compile(r"^[a-z0-9_\-]{1,256}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _role(ctx, iam, prefix: str, policy: dict) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "datazone-project-profile"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
        )
    )
    return arn


def _domain_listed(dz, domain_id: str):
    token = None
    while True:
        page = dz.list_domains(**({"nextToken": token} if token else {}))
        for item in page.get("items", []):
            if item["id"] == domain_id:
                return item["status"]
        token = page.get("nextToken")
        if not token:
            return None


def _domain_gone(dz, domain_id: str, budget_s: float) -> None:
    # A deleted domain answers GetDomain with AccessDeniedException, so absence is read from the list.
    deadline = time.monotonic() + budget_s
    while True:
        status = _domain_listed(dz, domain_id)
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(2)


def _delete_domain(dz, domain_id: str, budget_s: float) -> None:
    if _domain_listed(dz, domain_id) in (None, "DELETED"):
        return
    try:
        dz.delete_domain(identifier=domain_id, clientToken=str(uuid.uuid4()))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _domain_gone(dz, domain_id, budget_s)


def _delete_profile(dz, domain_id: str, profile_id: str) -> None:
    # Deleting the domain removes its profiles; a deleted domain refuses every call.
    if _domain_listed(dz, domain_id) in (None, "DELETED"):
        return
    try:
        dz.delete_project_profile(domainIdentifier=domain_id, identifier=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _domain(ctx, dz, iam) -> dict:
    """A V2 domain of the check's own, AVAILABLE, deleted (and waited gone) at cleanup."""
    exec_arn = _role(
        ctx,
        iam,
        "sim2real-behav-dzx-",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "datazone:GetDomain",
                        "datazone:GetProjectProfile",
                        "datazone:ListProjectProfiles",
                    ],
                    "Resource": "*",
                }
            ],
        },
    )
    service_arn = _role(
        ctx,
        iam,
        "sim2real-behav-dzs-",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["ssm:GetParameter"],
                    "Resource": f"arn:aws:ssm:*:{ctx.account}:parameter/amazon/datazone/profiles/*",
                }
            ],
        },
    )
    name = ctx.unique_name("sim2real-behav-dz-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name,
                domainExecutionRole=exec_arn,
                serviceRole=service_arn,
                domainVersion="V2",
                tags={"sim2real": "datazone-project-profile"},
                clientToken=str(uuid.uuid4()),
            )
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by the service.
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]
    ctx.on_cleanup(lambda: _delete_domain(dz, domain_id, 240.0), holds_earlier=True)
    deadline = time.monotonic() + _budget(ctx, 60.0, 600.0)
    while True:
        got = dz.get_domain(identifier=domain_id)
        if got["status"] == "AVAILABLE":
            return got
        assert got["status"] == "CREATING", f"domain reached {got['status']!r}, not AVAILABLE"
        assert time.monotonic() < deadline, "domain did not become AVAILABLE within its budget"
        time.sleep(2)


def _listed(dz, domain_id: str, name: str) -> list:
    items, token = [], None
    while True:
        kwargs = {"domainIdentifier": domain_id, "name": name, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = dz.list_project_profiles(**kwargs)
        items.extend(page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return items


def _poll_listed(ctx, dz, domain_id: str, name: str, want) -> list:
    deadline = time.monotonic() + _budget(ctx, 20.0, 60.0)
    while True:
        items = _listed(dz, domain_id, name)
        if want(items) or time.monotonic() > deadline:
            return items
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A project profile is created in the domain's root unit, its update is what a later read
    returns, and once deleted it is neither readable nor listed under its name.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_CreateProjectProfile.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain = _domain(ctx, dz, iam)
    domain_id = domain["id"]
    assert _DOMAIN_ID.match(domain_id), f"domain id {domain_id!r} breaks its documented pattern"
    root_unit = domain.get("rootDomainUnitId") or ""
    assert _UNIT_ID.match(root_unit), f"root domain unit id {root_unit!r} breaks its pattern"

    name = ctx.unique_name("sim2real-behav-pp-")
    tag = [{"key": "costcenter", "value": "analytics", "isValueEditable": True}]
    created = dz.create_project_profile(
        domainIdentifier=domain_id,
        name=name,
        description="profile before update",
        status="ENABLED",
        projectResourceTags=tag,
        allowCustomProjectResourceTags=False,
        projectResourceTagsDescription="tags every project carries",
    )
    profile_id = created["id"]
    ctx.on_cleanup(lambda: _delete_profile(dz, domain_id, profile_id))
    assert _PROFILE_ID.match(profile_id), f"profile id {profile_id!r} breaks its documented pattern"
    assert created["domainId"] == domain_id, f"create answered domainId {created['domainId']!r}"
    assert created["domainUnitId"] == root_unit, (
        f"profile placed in unit {created.get('domainUnitId')!r}, not the domain's root unit"
    )
    assert (created["name"], created["status"]) == (name, "ENABLED"), (
        f"create answered name/status {created['name']!r}/{created['status']!r}"
    )
    assert created["projectResourceTags"] == tag, (
        f"create answered tags {created.get('projectResourceTags')!r}"
    )

    listed = _poll_listed(ctx, dz, domain_id, name, lambda items: items)
    assert [i["id"] for i in listed] == [profile_id], (
        f"listing by name returned ids {[i['id'] for i in listed]!r}, expected only the new profile"
    )
    assert (listed[0]["name"], listed[0]["status"]) == (name, "ENABLED"), (
        f"listed item carried {listed[0]!r}"
    )

    updated = dz.update_project_profile(
        domainIdentifier=domain_id,
        identifier=profile_id,
        description="profile after update",
        status="DISABLED",
    )
    assert (updated["id"], updated["status"]) == (profile_id, "DISABLED"), (
        f"update answered id/status {updated['id']!r}/{updated['status']!r}"
    )

    read = dz.get_project_profile(domainIdentifier=domain_id, identifier=profile_id)
    assert (read["status"], read["description"]) == ("DISABLED", "profile after update"), (
        f"read after update returned status {read['status']!r}, description {read.get('description')!r}"
    )
    assert read["name"] == name, f"update renamed the profile to {read['name']!r}"
    assert read["projectResourceTags"] == tag, (
        f"an update naming no tags changed them to {read.get('projectResourceTags')!r}"
    )
    assert read["createdAt"] == created["createdAt"], (
        f"createdAt moved from {created['createdAt']!r} to {read['createdAt']!r}"
    )

    dz.delete_project_profile(domainIdentifier=domain_id, identifier=profile_id)
    code, message = _refusal(
        lambda: dz.get_project_profile(domainIdentifier=domain_id, identifier=profile_id)
    )
    assert code == "ResourceNotFoundException", f"reading the deleted profile gave {code!r}"
    assert message == "Project Profile not found", (
        f"reading the deleted profile said {message!r}"
    )
    remaining = _poll_listed(ctx, dz, domain_id, name, lambda items: not items)
    assert remaining == [], f"the deleted profile is still listed: {remaining!r}"

    _delete_domain(dz, domain_id, _budget(ctx, 60.0, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
