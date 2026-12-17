"""api-stage-import-into-s3-snapshot-data-set-rejected."""

from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-stage-import-into-s3-snapshot-data-set-rejected"
GROUP = "api-assets"
SERVICES = ["apigateway", "dataexchange"]

_STAGE = "v1"
_REST_API_ID = r"[a-z0-9]{10}"
_EXCHANGE_ID = r"[a-zA-Z0-9]{30,40}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string matching ``pattern`` whole; reported by shape, never by value."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not an id of the form {pattern} "
        f"(type {type(value).__name__}, length {len(value) if isinstance(value, str) else 0})"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20.0, 3.0 * 2**attempt))


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _revision_jobs(dx, data_set_id: str, revision_id: str) -> list:
    pages = dx.get_paginator("list_jobs").paginate(DataSetId=data_set_id, RevisionId=revision_id)
    return [job["Id"] for page in pages for job in page["Jobs"]]


def _data_set_with_revision(ctx, dx, asset_type: str) -> tuple[str, str]:
    data_set_id = dx.create_data_set(
        AssetType=asset_type,
        Name=ctx.unique_name("sim2real-xsvc-dxkind-"),
        Description=f"{asset_type} data set",
        Tags={"sim2real": CHECK},
    )["Id"]
    _shaped(data_set_id, _EXCHANGE_ID, f"CreateDataSet's Id for {asset_type}")
    ctx.on_cleanup(
        _teardown(lambda: dx.delete_data_set(DataSetId=data_set_id), "ResourceNotFoundException")
    )
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="api stage import")["Id"]
    _shaped(revision_id, _EXCHANGE_ID, f"CreateRevision's Id for {asset_type}")
    ctx.on_cleanup(
        _teardown(
            lambda: dx.delete_revision(DataSetId=data_set_id, RevisionId=revision_id),
            "ResourceNotFoundException",
        )
    )
    return data_set_id, revision_id


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An API Gateway stage import names a data set whose asset type must be API_GATEWAY_API: into an
    S3_SNAPSHOT data set it is refused with no job made, and the same stage into an API data set is
    accepted.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/creating-a-data-grant-api.html
    """
    apigw = ctx.client("apigateway")
    dx = ctx.client("dataexchange")

    api_name = ctx.unique_name("sim2real-xsvc-dxkind-")
    api_id = apigw.create_rest_api(
        name=api_name, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    _shaped(api_id, _REST_API_ID, "CreateRestApi's id")
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(
        restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM"
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    spec = apigw.get_export(
        restApiId=api_id, stageName=_STAGE, exportType="oas30", accepts="application/json"
    )["body"].read()
    md5 = base64.b64encode(hashlib.md5(spec).digest()).decode()

    def details(data_set_id: str, revision_id: str) -> dict:
        return {
            "ImportAssetFromApiGatewayApi": {
                "ApiId": api_id,
                "ApiName": api_name,
                "ApiSpecificationMd5Hash": md5,
                "DataSetId": data_set_id,
                "ProtocolType": "REST",
                "RevisionId": revision_id,
                "Stage": _STAGE,
            }
        }

    s3_set, s3_revision = _data_set_with_revision(ctx, dx, "S3_SNAPSHOT")
    refused = _refusal(
        lambda: dx.create_job(
            Type="IMPORT_ASSET_FROM_API_GATEWAY_API", Details=details(s3_set, s3_revision)
        )
    )
    expected = (
        "ValidationException",
        "Cannot create job with incompatible asset type. The given data set's asset type: "
        "S3_SNAPSHOT does not match the required asset type for a "
        "IMPORT_ASSET_FROM_API_GATEWAY_API job: API_GATEWAY_API.",
    )
    assert refused == expected, (
        f"the import into S3_SNAPSHOT answered {refused!r}, expected {expected!r}"
    )
    left = _revision_jobs(dx, s3_set, s3_revision)
    assert left == [], f"the refused import left {len(left)} job(s) on the S3_SNAPSHOT revision"

    api_set, api_revision = _data_set_with_revision(ctx, dx, "API_GATEWAY_API")
    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_API_GATEWAY_API", Details=details(api_set, api_revision)
    )
    _shaped(job["Id"], _EXCHANGE_ID, "the control CreateJob's Id")
    # The control job is never started, so cancelling it imports nothing.
    ctx.on_cleanup(_teardown(lambda: dx.cancel_job(JobId=job["Id"]), "ResourceNotFoundException"))
    read = dx.get_job(JobId=job["Id"])
    echoed = read["Details"]["ImportAssetFromApiGatewayApi"]
    got = (read["State"], echoed.get("DataSetId") == api_set, echoed.get("Stage"))
    assert got == ("WAITING", True, _STAGE), (
        f"the control job reads (state, data set matches, stage) = {got!r}"
    )
    assert _revision_jobs(dx, api_set, api_revision) == [job["Id"]], (
        "the API data set's revision must list exactly the accepted job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
