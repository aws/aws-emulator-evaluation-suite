"""notebook-client-token-reuse-different-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notebook-client-token-reuse-different-name-rejected"
GROUP = "idempotency"
SERVICES = ["datazone"]

# DataZone answers generated ids as 14 lowercase letters and digits; a domain id adds a dzd- prefix.
_DOMAIN_ID = re.compile(r"dzd[-_][a-z0-9]{14}")
_GENERATED_ID = re.compile(r"[a-z0-9]{14}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateNotebook refuses a client token already used for a different notebook with
    ConflictException, creates nothing for it, and accepts the same request under a fresh token.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_and_project(ctx, dz)
    token = ctx.unique_name("nb-token-")
    first_name = ctx.unique_name("sim2real-nb-first-")
    second_name = ctx.unique_name("sim2real-nb-second-")

    first = dz.create_notebook(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                               name=first_name, clientToken=token)
    _notebook_cleanup(ctx, dz, domain_id, project_id, first["id"])
    _shaped(_GENERATED_ID, first["id"], "CreateNotebook")
    assert first["name"] == first_name and first["status"] == "ACTIVE", (
        f"CreateNotebook answered name {first['name']!r} status {first['status']!r}"
    )

    got = _refusal(lambda: dz.create_notebook(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        name=second_name, clientToken=token))
    assert got == ("ConflictException", "Not fully identical request"), (
        f"reusing the client token for another name answered {got!r}"
    )
    assert _names(dz, domain_id, project_id) == [first_name], (
        f"after the refused create the project lists {_names(dz, domain_id, project_id)!r}"
    )

    second = dz.create_notebook(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                                name=second_name, clientToken=ctx.unique_name("nb-token-"))
    _notebook_cleanup(ctx, dz, domain_id, project_id, second["id"])
    _shaped(_GENERATED_ID, second["id"], "CreateNotebook")
    assert second["id"] != first["id"], "a fresh token returned the first notebook's id"
    assert _names(dz, domain_id, project_id) == sorted([first_name, second_name]), (
        f"with a fresh token the project lists {_names(dz, domain_id, project_id)!r}"
    )


# ----- setup and teardown -----
def _absorb(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return _go


def _execution_role(ctx):
    """An IAM role DataZone may assume for the domain, deleted last."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzts-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "datazone"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_absorb(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_domain_and_wait(dz, domain_id, budget_s=50.0):
    """Delete the domain, then read until it is gone so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + budget_s
    while True:
        # Once deletion starts GetDomain stops answering for the domain; the listing still shows it.
        listed = [d["status"] for page in dz.get_paginator("list_domains").paginate()
                  for d in page["items"] if d["id"] == domain_id]
        if not listed or listed[0] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {listed[0]!r} {budget_s}s after DeleteDomain")
        time.sleep(2)


def _domain_and_project(ctx, dz):
    """A fresh domain and one project inside it; both torn down after their contents."""
    role_arn = _execution_role(ctx)
    domain = None
    for attempt in range(10):
        try:
            domain = dz.create_domain(
                name=ctx.unique_name("sim2real-dzts-"),
                domainExecutionRole=role_arn,
                tags={"sim2real": "datazone"},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    domain_id = domain["id"]
    ctx.on_cleanup(lambda: _delete_domain_and_wait(dz, domain_id))
    _shaped(_DOMAIN_ID, domain_id, "CreateDomain")
    deadline = time.monotonic() + 240
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            break
        assert time.monotonic() < deadline, f"domain still {status!r} 240s after CreateDomain"
        time.sleep(2)
    project_name = ctx.unique_name("sim2real-dzts-proj-")
    for attempt in range(10):
        try:
            project_id = dz.create_project(domainIdentifier=domain_id, name=project_name)["id"]
            break
        except ClientError as exc:
            # DataZone assumes the domain role to create a project; it may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_absorb(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException",
    ))
    _shaped(_GENERATED_ID, project_id, "CreateProject")
    return domain_id, project_id


def _shaped(pattern, value, what):
    """Fail unless ``value`` is an id of ``pattern``'s shape; return it."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{what} id has an unexpected shape: {value!r}"
    return value


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _notebook_cleanup(ctx, dz, domain_id, project_id, notebook_id):
    """Delete the notebook if the project still lists it; a deleted one is no longer listed."""

    def _go():
        live = {n["id"] for n in dz.list_notebooks(
            domainIdentifier=domain_id, owningProjectIdentifier=project_id)["items"]}
        if notebook_id in live:
            dz.delete_notebook(domainIdentifier=domain_id, identifier=notebook_id)

    ctx.on_cleanup(_go)


def _names(dz, domain_id, project_id):
    return sorted(n["name"] for n in dz.list_notebooks(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id)["items"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
