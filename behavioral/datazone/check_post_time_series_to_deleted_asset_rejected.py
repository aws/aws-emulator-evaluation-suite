"""post-time-series-to-deleted-asset-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-time-series-to-deleted-asset-rejected"
GROUP = "time-series"
SERVICES = ["datazone"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PostTimeSeriesDataPoints accepts points for a live asset and refuses them with
    ResourceNotFoundException once that asset is deleted.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    asset_id, form = _asset_with_form(ctx, dz, domain_id, project_id)
    when = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)

    def _post(note):
        return dz.post_time_series_data_points(
            domainIdentifier=domain_id,
            entityIdentifier=asset_id,
            entityType="ASSET",
            forms=[
                {
                    "formName": "Readings",
                    "typeIdentifier": form,
                    "timestamp": when,
                    "content": json.dumps({"note": note}),
                }
            ],
        )

    accepted = _post("before-delete")
    assert accepted["entityId"] == asset_id, (
        f"the post must name the asset it was made for, got entityId shape {len(accepted['entityId'])}"
    )

    dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id)
    gone = _refusal(lambda: dz.get_asset(domainIdentifier=domain_id, identifier=asset_id))
    assert gone == (
        "ResourceNotFoundException",
        "The given Asset doesn't exist. Try creating Asset before accessing it.",
    ), f"GetAsset on the deleted asset: got {gone!r}"

    got = _refusal(lambda: _post("after-delete"))
    assert got == ("ResourceNotFoundException", "Requested asset cannot be found in domain"), (
        f"posting time series points to a deleted asset: got {got!r}"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
