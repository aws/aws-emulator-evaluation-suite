"""post-time-series-client-token-reuse-with-different-forms-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-time-series-client-token-reuse-with-different-forms-rejected"
GROUP = "time-series"
SERVICES = ["datazone"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A clientToken replayed with identical forms succeeds without storing a second point, while the
    same token with different forms is refused with ConflictException and stores nothing.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    asset_id, form = _asset_with_form(ctx, dz, domain_id, project_id)
    when = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
    token = ctx.unique_name("sim2real-tok-")

    def _post(note, at, client_token):
        return dz.post_time_series_data_points(
            domainIdentifier=domain_id,
            entityIdentifier=asset_id,
            entityType="ASSET",
            clientToken=client_token,
            forms=[
                {
                    "formName": "Readings",
                    "typeIdentifier": form,
                    "timestamp": at,
                    "content": json.dumps({"note": note}),
                }
            ],
        )["forms"]

    first = _post("calibrated", when, token)
    assert len(first) == 1, f"one form posted, {len(first)} returned: {first!r}"
    first_id = first[0]["id"]

    replay = _post("calibrated", when, token)
    assert [json.loads(f["content"]) for f in replay] == [{"note": "calibrated"}], (
        f"an identical replay of the token must succeed with the same forms, got {replay!r}"
    )

    got = _refusal(lambda: _post("drifted", when + timedelta(minutes=1), token))
    assert got == ("ConflictException", "Not fully identical request"), (
        f"reusing a clientToken with different forms: got {got!r}"
    )

    def _listed():
        pages = dz.get_paginator("list_time_series_data_points").paginate(
            domainIdentifier=domain_id,
            entityIdentifier=asset_id,
            entityType="ASSET",
            formName="Readings",
        )
        try:
            return sorted(item["id"] for page in pages for item in page["items"])
        except ClientError as exc:
            # a form name with no visible points yet reads as not found
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []

    stored = _poll(_listed, lambda ids: bool(ids))
    assert stored == [first_id], (
        f"only the first post may be stored after the replay and the refusal, listed {stored!r}"
    )

    fresh = _post("drifted", when + timedelta(minutes=1), ctx.unique_name("sim2real-tok-"))
    second_id = fresh[0]["id"]
    assert second_id != first_id, "a post under a new token must store a new data point"
    both = _poll(_listed, lambda ids: second_id in ids)
    assert both == sorted([first_id, second_id]), (
        f"after the same forms under a new token, expected exactly both points listed, got {both!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(fn, retry_codes, attempts=10):
    """Call ``fn`` until it stops raising one of ``retry_codes`` (IAM trust propagation)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _domain_gone(dz, domain_id, budget_s=240.0):
    """Delete the domain and wait until a read no longer finds it, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = dz.get_domain(identifier=domain_id)["status"]
        except ClientError as exc:
            # a deleted domain reads as not found, or as denied once its tags are gone
            if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
                return
            raise
        if status == "DELETED":
            return
        if status == "DELETION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not finish deleting: last status {status!r}")
        time.sleep(2)


def _domain_with_project(ctx, dz):
    """A fresh domain, AVAILABLE, with one project; every piece is torn down after use."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dzexec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain_id = _settle(
        lambda: dz.create_domain(
            name=ctx.unique_name("sim2real-dz-"),
            description="sim2real",
            domainExecutionRole=role_arn,
            tags={"sim2real": CHECK},
        )["id"],
        ("ValidationException", "AccessDeniedException"),
    )
    ctx.on_cleanup(lambda: _domain_gone(dz, domain_id))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            break
        assert status == "CREATING" and time.monotonic() < deadline, (
            f"domain never became AVAILABLE: last status {status!r}"
        )
        time.sleep(2)
    project_id = _settle(
        lambda: dz.create_project(
            domainIdentifier=domain_id,
            name=ctx.unique_name("sim2real-dzp-"),
            resourceTags={"sim2real": CHECK},
        )["id"],
        ("AccessDeniedException", "ValidationException"),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_project(
                domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    return domain_id, project_id


def _asset_with_form(ctx, dz, domain_id, project_id):
    """A custom form type, an asset type carrying it and one asset of that type: (asset id, form)."""
    form = ctx.unique_name("Sim2realReading").replace("-", "")
    model = {"smithy": f"structure {form} {{\n    note: String\n}}"}
    dz.create_form_type(
        domainIdentifier=domain_id,
        name=form,
        model=model,
        owningProjectIdentifier=project_id,
        status="ENABLED",
    )

    # the form type and asset type go with the domain: recorded time series history keeps
    # DeleteFormType refusing, and the domain delete removes both
    revision = dz.get_form_type(domainIdentifier=domain_id, formTypeIdentifier=form)["revision"]
    type_name = ctx.unique_name("Sim2realMeter").replace("-", "")
    dz.create_asset_type(
        domainIdentifier=domain_id,
        name=type_name,
        owningProjectIdentifier=project_id,
        formsInput={form: {"typeIdentifier": form, "typeRevision": revision, "required": False}},
    )
    asset_id = dz.create_asset(
        domainIdentifier=domain_id,
        name=ctx.unique_name("sim2real-dza-"),
        typeIdentifier=type_name,
        owningProjectIdentifier=project_id,
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
            "ResourceNotFoundException",
        )
    )
    return asset_id, form


def _poll(read, done, budget_s=60.0):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"the read never reached the expected state; last {value!r}")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
