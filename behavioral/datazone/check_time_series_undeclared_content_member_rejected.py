"""time-series-undeclared-content-member-rejected."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "time-series-undeclared-content-member-rejected"
GROUP = "data-quality"
SERVICES = ["datazone"]

# DataZone answers generated ids as 14 lowercase letters and digits; a domain id adds a dzd- prefix.
_DOMAIN_ID = re.compile(r"dzd[-_][a-z0-9]{14}")
_GENERATED_ID = re.compile(r"[a-z0-9]{14}")

_FORM_TYPE = "amazon.datazone.DataQualityResultFormType"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A data quality point whose content carries a member the form type does not declare is refused
    with ValidationException naming that member, and nothing is stored for it.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_and_project(ctx, dz)
    asset_id = _owned_asset(ctx, dz, domain_id, project_id)
    form = ctx.unique_name("nightly").replace("-", "")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    def post(when, content):
        made = dz.post_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            forms=[{"formName": form, "typeIdentifier": _FORM_TYPE, "timestamp": when, "content": content}],
        )["forms"][0]["id"]
        return _shaped(_GENERATED_ID, made, "PostTimeSeriesDataPoints")

    def listed():
        return [i["id"] for i in dz.list_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", formName=form,
        )["items"]]

    control = post(now - dt.timedelta(hours=6), _quality("PASS", 100.0))
    assert listed() == [control], f"after the control post the form lists {listed()!r}"

    extra = json.loads(_quality("FAIL", 0.0))
    extra["reviewer"] = "data-steward"
    refused_at = now - dt.timedelta(hours=1)
    got = _refusal(lambda: post(refused_at, json.dumps(extra)))
    want = ("ValidationException",
            "$.DataQualityResultForm.reviewer: is not defined in the schema "
            "and the schema does not allow additional properties")
    assert got == want, f"posting an undeclared content member answered {got!r}, expected {want!r}"
    assert listed() == [control], f"the refused post left the form listing {listed()!r}"

    del extra["reviewer"]
    accepted = post(refused_at, json.dumps(extra))
    assert set(listed()) == {control, accepted}, (
        f"the same point without the undeclared member was not stored: {listed()!r}"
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


def _owned_asset(ctx, dz, domain_id, project_id):
    """A custom asset type with no forms and one asset of it, both deleted afterwards."""
    type_name = ctx.unique_name("Sim2realQualityType")
    dz.create_asset_type(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        name=type_name, formsInput={},
    )
    ctx.on_cleanup(_absorb(
        lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=type_name),
        "ResourceNotFoundException",
    ))
    asset_id = dz.create_asset(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        name=ctx.unique_name("sim2real-dzts-asset-"), typeIdentifier=type_name,
    )["id"]
    ctx.on_cleanup(_absorb(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
        "ResourceNotFoundException",
    ))
    return _shaped(_GENERATED_ID, asset_id, "CreateAsset")


def _quality(status, percent):
    """A one-rule data quality result in the shape of the managed result form type."""
    return json.dumps({
        "evaluations": [{
            "types": ["Completeness"],
            "description": 'Completeness "order_id" >= 0.9',
            "details": {},
            "applicableFields": ["order_id"],
            "status": status,
        }],
        "passingPercentage": percent,
        "evaluationsCount": 1,
    })


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
