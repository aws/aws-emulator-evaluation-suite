"""project-profile-duplicate-name-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-profile-duplicate-name-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second project profile with a name the domain already holds is refused with a conflict
    and creates nothing; once the holder is deleted the same name is accepted again.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_CreateProjectProfile.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _domain(ctx, dz, iam)["id"]
    assert _DOMAIN_ID.match(domain_id), f"domain id {domain_id!r} breaks its documented pattern"

    name = ctx.unique_name("sim2real-behav-pp-")
    first = dz.create_project_profile(domainIdentifier=domain_id, name=name, status="ENABLED")
    first_id = first["id"]
    ctx.on_cleanup(lambda: _delete_profile(dz, domain_id, first_id))
    assert _PROFILE_ID.match(first_id), f"profile id {first_id!r} breaks its documented pattern"

    code, message = _refusal(
        lambda: dz.create_project_profile(domainIdentifier=domain_id, name=name, status="DISABLED")
    )
    assert code == "ConflictException", f"a second profile named like the first gave {code!r}"
    prefix = "Conflict with projectProfile "
    assert (
        message.startswith(prefix)
        and message.endswith(first_id)
        and len(message) == len(prefix) + len(first_id)
    ), f"the conflict message is not the template naming the holding profile: {message!r}"

    listed = _poll_listed(ctx, dz, domain_id, name, lambda items: items)
    assert [(i["id"], i["status"]) for i in listed] == [(first_id, "ENABLED")], (
        f"after the refused create, the name lists {listed!r}, expected only the first profile"
    )

    neighbour = dz.create_project_profile(
        domainIdentifier=domain_id, name=f"{name}-b", status="DISABLED"
    )
    neighbour_id = neighbour["id"]
    ctx.on_cleanup(lambda: _delete_profile(dz, domain_id, neighbour_id))
    assert _PROFILE_ID.match(neighbour_id), f"profile id {neighbour_id!r} breaks its pattern"
    assert neighbour["name"] == f"{name}-b", f"the neighbour was created as {neighbour['name']!r}"
    assert neighbour_id != first_id, "the neighbour profile reused the first profile's id"

    dz.delete_project_profile(domainIdentifier=domain_id, identifier=first_id)
    _poll_listed(ctx, dz, domain_id, name, lambda items: not items)
    again = dz.create_project_profile(domainIdentifier=domain_id, name=name, status="DISABLED")
    again_id = again["id"]
    ctx.on_cleanup(lambda: _delete_profile(dz, domain_id, again_id))
    assert _PROFILE_ID.match(again_id), f"profile id {again_id!r} breaks its documented pattern"
    assert again_id != first_id, "the re-created profile came back under the deleted profile's id"
    read = dz.get_project_profile(domainIdentifier=domain_id, identifier=again_id)
    assert (read["name"], read["status"]) == (name, "DISABLED"), (
        f"the re-created profile reads {read['name']!r}/{read['status']!r}"
    )

    _delete_domain(dz, domain_id, _budget(ctx, 60.0, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
