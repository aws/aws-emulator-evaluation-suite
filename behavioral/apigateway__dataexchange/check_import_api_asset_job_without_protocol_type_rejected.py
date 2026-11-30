"""import-api-asset-job-without-protocol-type-rejected."""

from __future__ import annotations

import base64
import hashlib
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-asset-job-without-protocol-type-rejected"
GROUP = "api-assets"
SERVICES = ["apigateway", "dataexchange"]

_STAGE = "published"


def _gone_ok(undo, *codes):
    """A teardown calling ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _delete_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _jobs_for(dx, data_set_id, revision_id):
    pages = dx.get_paginator("list_jobs").paginate(DataSetId=data_set_id, RevisionId=revision_id)
    return [job["Id"] for page in pages for job in page["Jobs"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An IMPORT_ASSET_FROM_API_GATEWAY_API job naming a REST API stage is created WAITING with
    the request echoed, and the same request without ProtocolType is refused with no job made.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/import-API-asset.html
    """
    apigw = ctx.client("apigateway")
    dx = ctx.client("dataexchange")
    # Lets the request reach the service without a member the model marks required.
    dx_raw = ctx.client("dataexchange", config=Config(parameter_validation=False))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-dxapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    data_set_id = dx.create_data_set(
        AssetType="API_GATEWAY_API",
        Name=ctx.unique_name("sim2real-xsvc-dxset-"),
        Description="sim2real API asset data set",
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: dx.delete_data_set(DataSetId=data_set_id), "ResourceNotFoundException")
    )
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="sim2real")["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: dx.delete_revision(DataSetId=data_set_id, RevisionId=revision_id),
            "ResourceNotFoundException",
        )
    )

    spec = json.dumps(
        {"openapi": "3.0.1", "info": {"title": "sim2real", "version": "1"}, "paths": {}}
    ).encode()
    details = {
        "ApiId": api_id,
        "ApiName": "sim2real-api",
        "ApiSpecificationMd5Hash": base64.b64encode(hashlib.md5(spec).digest()).decode(),
        "DataSetId": data_set_id,
        "RevisionId": revision_id,
        "Stage": _STAGE,
    }

    without_protocol = _refusal(
        lambda: dx_raw.create_job(
            Type="IMPORT_ASSET_FROM_API_GATEWAY_API",
            Details={"ImportAssetFromApiGatewayApi": dict(details)},
        )
    )
    expected = (
        "ValidationException",
        'The following parameter(s) are not valid: '
        '"Details.ImportAssetFromApiGatewayApi.ProtocolType" is required.',
    )
    assert without_protocol == expected, (
        f"a job request without ProtocolType must be refused, got {without_protocol!r}"
    )
    assert _jobs_for(dx, data_set_id, revision_id) == [], (
        f"the refused request left jobs {_jobs_for(dx, data_set_id, revision_id)!r}"
    )

    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_API_GATEWAY_API",
        Details={"ImportAssetFromApiGatewayApi": {**details, "ProtocolType": "REST"}},
    )
    # A job that is never started is cancelled, so nothing is imported.
    ctx.on_cleanup(_gone_ok(lambda: dx.cancel_job(JobId=job["Id"]), "ResourceNotFoundException"))
    assert job["State"] == "WAITING", f"a new import job must wait to be started, got {job['State']!r}"
    echoed = dx.get_job(JobId=job["Id"])["Details"]["ImportAssetFromApiGatewayApi"]
    got = {k: echoed.get(k) for k in ("ApiId", "Stage", "ProtocolType", "DataSetId", "RevisionId")}
    want = {
        "ApiId": api_id,
        "Stage": _STAGE,
        "ProtocolType": "REST",
        "DataSetId": data_set_id,
        "RevisionId": revision_id,
    }
    assert got == want, f"GetJob echoed {got!r}, expected {want!r}"
    assert _jobs_for(dx, data_set_id, revision_id) == [job["Id"]], (
        f"the revision must list exactly the accepted job, got {_jobs_for(dx, data_set_id, revision_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
