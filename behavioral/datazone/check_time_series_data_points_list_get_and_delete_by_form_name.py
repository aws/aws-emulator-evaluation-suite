"""time-series-data-points-list-get-and-delete-by-form-name."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "time-series-data-points-list-get-and-delete-by-form-name"
GROUP = "time-series"
SERVICES = ["datazone"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Time series points are listed per form name and time window, read back with their content,
    and DeleteTimeSeriesDataPoints empties one form name's listing while another's remains.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    asset_id, form = _asset_with_form(ctx, dz, domain_id, project_id)
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    entity = {"domainIdentifier": domain_id, "entityIdentifier": asset_id, "entityType": "ASSET"}

    def _post(form_name, note, at):
        forms = dz.post_time_series_data_points(
            **entity,
            forms=[
                {
                    "formName": form_name,
                    "typeIdentifier": form,
                    "timestamp": at,
                    "content": json.dumps({"note": note}),
                }
            ],
        )["forms"]
        assert len(forms) == 1 and forms[0]["formName"] == form_name, (
            f"posting one {form_name!r} point returned {forms!r}"
        )
        return forms[0]["id"]

    early = _post("Readings", "early", base)
    late = _post("Readings", "late", base + timedelta(minutes=60))
    other = _post("Audit", "kept", base + timedelta(minutes=30))

    def _ids(form_name, **window):
        try:
            return _list_ids(form_name, **window)
        except ClientError as exc:
            # a form name with no stored points reads as not found
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []

    def _list_ids(form_name, **window):
        pages = dz.get_paginator("list_time_series_data_points").paginate(
            **entity, formName=form_name, **window
        )
        return sorted(item["id"] for page in pages for item in page["items"])

    readings = _poll(lambda: _ids("Readings"), lambda ids: len(ids) >= 2)
    assert readings == sorted([early, late]), (
        f"ListTimeSeriesDataPoints for 'Readings' must hold exactly its two points, got {readings!r}"
    )
    windowed = _poll(lambda: _ids("Readings", startedAt=base + timedelta(minutes=30)), bool)
    assert early not in windowed, f"a window starting after the early point must exclude it, got {windowed!r}"
    assert windowed == [late], (
        f"a window starting between the two points must hold only the later one, got {windowed!r}"
    )

    point = dz.get_time_series_data_point(**entity, formName="Readings", identifier=early)
    assert point["formName"] == "Readings", f"GetTimeSeriesDataPoint formName {point['formName']!r}"
    assert json.loads(point["form"]["content"]) == {"note": "early"}, (
        f"the stored content must read back as posted, got {point['form'].get('content')!r}"
    )
    assert point["form"]["timestamp"] == base, (
        f"the stored timestamp must read back as posted: {point['form']['timestamp']!r} vs {base!r}"
    )

    dz.delete_time_series_data_points(**entity, formName="Readings")
    remaining = _poll(lambda: _ids("Readings"), lambda ids: not ids)
    assert remaining == [], f"after DeleteTimeSeriesDataPoints 'Readings' still lists {remaining!r}"
    code, message = _refusal(lambda: _list_ids("Readings"))
    assert code == "ResourceNotFoundException", (
        f"listing a form name whose points were all deleted: {code!r} {message!r}"
    )
    assert (
        message.startswith("The given formName=Readings not exist under entityId=")
        and message.endswith(f"{asset_id}.")
    ), (
        f"the refusal must name the form name and the asset, got {message!r}"
    )
    audit = _poll(lambda: _ids("Audit"), bool)
    assert audit == [other], f"deleting 'Readings' points must leave the 'Audit' point in place, got {audit!r}"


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
