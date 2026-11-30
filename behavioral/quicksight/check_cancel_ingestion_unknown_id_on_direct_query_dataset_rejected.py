"""cancel-ingestion-unknown-id-on-direct-query-dataset-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-ingestion-unknown-id-on-direct-query-dataset-rejected"
GROUP = "ingestion"
SERVICES = ["quicksight"]

_SQL = "SELECT 'north' AS region, 11 AS units UNION ALL SELECT 'south', 4"


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _poll(read, done, what, budget_s):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _build_dataset(ctx, qs, s3):
    """Bucket, Athena workgroup, QuickSight role, data source and a direct-query data set, every
    one registered for deletion. Returns the data set id."""
    acct, region = ctx.account, ctx.region
    iam, athena = ctx.client("iam"), ctx.client("athena")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-qsing-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    workgroup = ctx.unique_name("sim2real-qsing-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=tag,
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    role = ctx.unique_name("sim2real-qsing-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "quicksight.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": acct}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "athena:*",
             "Resource": f"arn:aws:athena:{region}:{acct}:workgroup/{workgroup}"},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["athena:ListWorkGroups", "athena:ListDataCatalogs", "athena:GetDataCatalog"]},
            {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}/*",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"]},
            {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}",
             "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"]},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="athena-results", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="athena-results"), "NoSuchEntity"))

    source_arn = None
    # A new role is not assumable by QuickSight at once and no API reports when it is: the
    # connection test then fails ACCESS_DENIED, so retry a bounded number of times.
    for attempt in range(7):
        source_id = ctx.unique_name("sim2real-qsing-src-")
        qs.create_data_source(
            AwsAccountId=acct, DataSourceId=source_id, Name=source_id, Type="ATHENA",
            DataSourceParameters={"AthenaParameters": {"WorkGroup": workgroup, "RoleArn": role_arn}},
            Tags=tag,
        )
        ctx.on_cleanup(_teardown(
            lambda sid=source_id: qs.delete_data_source(AwsAccountId=acct, DataSourceId=sid),
            "ResourceNotFoundException"))
        source = _poll(
            lambda sid=source_id: qs.describe_data_source(AwsAccountId=acct, DataSourceId=sid)["DataSource"],
            lambda d: d["Status"] in ("CREATION_SUCCESSFUL", "CREATION_FAILED"),
            "the Athena data source", 120,
        )
        if source["Status"] == "CREATION_SUCCESSFUL":
            source_arn = source["Arn"]
            break
        if source.get("ErrorInfo", {}).get("Type") != "ACCESS_DENIED":
            raise AssertionError(f"Athena data source failed for a reason other than role readiness: {source!r}")
        time.sleep(2 ** (attempt + 1))
    assert source_arn, f"the Athena data source never connected; last state {source!r}"

    dataset_id = ctx.unique_name("sim2real-qsing-ds-")
    qs.create_data_set(
        AwsAccountId=acct, DataSetId=dataset_id, Name=dataset_id, ImportMode="DIRECT_QUERY",
        PhysicalTableMap={"units": {"CustomSql": {
            "DataSourceArn": source_arn, "Name": "units", "SqlQuery": _SQL,
            "Columns": [{"Name": "region", "Type": "STRING"}, {"Name": "units", "Type": "INTEGER"}],
        }}},
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(
        lambda: qs.delete_data_set(AwsAccountId=acct, DataSetId=dataset_id), "ResourceNotFoundException"))

    return dataset_id


def _stable(dataset):
    """The data set description without its timestamps, which a read may refresh."""
    return {k: v for k, v in dataset.items() if k not in ("CreatedTime", "LastUpdatedTime")}


def _refusal(fn):
    """(HTTP status, code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "requires:quicksight-subscription")
def run(ctx) -> None:
    """CancelIngestion of an ingestion id a direct-query data set has no record of is refused 400
    InvalidParameterValueException naming both ids, while an unknown data set is refused 404; the
    existing data set, its refused ingestion and its tags are read back unchanged as the control.

    Reference: https://docs.aws.amazon.com/quicksight/latest/APIReference/API_CancelIngestion.html
    """
    qs, s3 = ctx.client("quicksight"), ctx.client("s3")
    acct = ctx.account
    dataset_id = _build_dataset(ctx, qs, s3)
    dataset = qs.describe_data_set(AwsAccountId=acct, DataSetId=dataset_id)["DataSet"]
    assert dataset["ImportMode"] == "DIRECT_QUERY", f"data set import mode is {dataset['ImportMode']!r}"

    ingestion_id = ctx.unique_name("sim2real-qsing-run-")
    not_spice = _refusal(lambda: qs.create_ingestion(
        AwsAccountId=acct, DataSetId=dataset_id, IngestionId=ingestion_id))
    assert not_spice == (
        400, "InvalidParameterValueException",
        f"DataSet is not accelerated. Will not refresh. datasetId: {dataset['Arn']}",
    ), f"starting an ingestion of a direct-query data set answered {not_spice!r}"

    # The message continues past this sentence with a request-dependent suffix left ungraded.
    no_record = f"No record with datasetId {dataset_id} and ingestionId {ingestion_id}"
    cancelled = _refusal(lambda: qs.cancel_ingestion(
        AwsAccountId=acct, DataSetId=dataset_id, IngestionId=ingestion_id))
    assert cancelled[:2] == (400, "InvalidParameterValueException") and (
        cancelled[2] == no_record or cancelled[2].startswith(no_record + " ")), (
        f"cancelling an ingestion with no record answered {cancelled!r}")

    described = _refusal(lambda: qs.describe_ingestion(
        AwsAccountId=acct, DataSetId=dataset_id, IngestionId=ingestion_id))
    assert described[:2] == (400, "InvalidParameterValueException") and (
        described[2] == no_record or described[2].startswith(no_record + " ")), (
        f"reading the refused ingestion id answered {described!r}")

    missing_dataset = ctx.unique_name("sim2real-qsing-nods-")
    unknown = _refusal(lambda: qs.cancel_ingestion(
        AwsAccountId=acct, DataSetId=missing_dataset, IngestionId=ingestion_id))
    assert unknown == (404, "ResourceNotFoundException", f"PreparedDataSource {missing_dataset} is not found."), (
        f"cancelling under a data set that does not exist answered {unknown!r}")

    after = qs.describe_data_set(AwsAccountId=acct, DataSetId=dataset_id)["DataSet"]
    assert _stable(after) == _stable(dataset), (
        f"the refused calls changed the data set: before {_stable(dataset)!r}, after {_stable(after)!r}")
    tags_now = qs.list_tags_for_resource(ResourceArn=dataset["Arn"])["Tags"]
    assert tags_now == [{"Key": "sim2real", "Value": CHECK}], f"the data set's tags became {tags_now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
