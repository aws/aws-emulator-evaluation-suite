"""import-job-publishes-attribution-report-to-s3-path."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-job-publishes-attribution-report-to-s3-path"
GROUP = "metric-attribution"
SERVICES = ["personalize", "s3"]

_SETUP_WAIT_S = 300.0
_IMPORT_WAIT_S = 1200.0
_REPORT_WAIT_S = 600.0
_GONE_WAIT_S = 300.0
_REPORT_PREFIX = "attribution-reports/"
_COUNTED_EVENT = "purchase"
_OTHER_EVENT = "browse"
_METRIC = "PURCHASECOUNT"
_MIN_INTERACTIONS = 1000
_EXPRESSION = "SAMPLECOUNT()"
_REPORT_COLUMNS = [
    "METRIC_NAME", "EVENT_TYPE", "VALUE", "MATH_FUNCTION", "EVENT_ATTRIBUTION_SOURCE", "TIMESTAMP",
]
_SCHEMA = json.dumps({
    "type": "record",
    "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "EVENT_TYPE", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
    "version": "1.0",
})
_TAGS = [{"tagKey": "sim2real", "tagValue": CHECK}]


def _cap(ctx, want_s):
    """want_s, held under the runner's remaining time and never below 30 s."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - 60.0))


def _until(read, ok, *, limit_s, label):
    """Read, then back off up to 15 s, until ok(value); raise with the last value at limit_s."""
    stop = time.monotonic() + limit_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_and_wait(delete, describe, label):
    """Delete a Personalize resource, then wait until its describe answers ResourceNotFoundException."""
    delete()

    def absent():
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(absent, bool, limit_s=_GONE_WAIT_S, label=f"{label} deleted")


def _status(describe, key):
    """The resource's status; a failed create raises with its reason."""
    body = describe()[key]
    if body["status"] == "CREATE FAILED":
        raise AssertionError(f"{key} is CREATE FAILED: {body.get('failureReason')!r}")
    return body["status"]


def _role_settled(call):
    """A just-created role can be refused as unusable for a short while; retry that refusal only."""
    pause = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _report_keys(s3, bucket):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_REPORT_PREFIX):
        keys += [o["Key"] for o in page.get("Contents", [])
                 if o["Key"].rsplit("/", 1)[-1].startswith("AggregatedAttributionMetrics")]
    return keys


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An import job created with publishAttributionMetricsToS3 writes an attribution report CSV
    under the metric attribution's S3 path, whose SAMPLECOUNT rows add up to the imported events.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/metric-attribution-results-s3.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDatasetImportJob.html
    """
    pz = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-pzrep-").lower()[:63].rstrip("-")
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    def _empty(b=bucket):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=b, Delete={"Objects": batch, "Quiet": True})

    ctx.on_cleanup(_teardown(_empty, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ServiceReadsInputAndWritesReports",
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
        }],
    }))

    # An interactions import is refused below 1000 interactions, so the file holds exactly that many,
    # each with its own timestamp from the last hour.
    now = int(time.time())
    rows_in = [
        (f"shopper-{n % 25}", f"sku-{n % 40}", _COUNTED_EVENT if n % 5 < 3 else _OTHER_EVENT, now - 3600 - 3 * n)
        for n in range(_MIN_INTERACTIONS)
    ]
    counted_rows = [r for r in rows_in if r[2] == _COUNTED_EVENT]
    body = "USER_ID,ITEM_ID,EVENT_TYPE,TIMESTAMP\n" + "".join(f"{u},{i},{e},{t}\n" for u, i, e, t in rows_in)
    s3.put_object(Bucket=bucket, Key="input/interactions.csv", Body=body.encode())

    role_name = ctx.unique_name("sim2real-xsvc-pzrep-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="report-bucket-and-metrics",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                 "Resource": [bucket_arn, f"{bucket_arn}/*"]},
                {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="report-bucket-and-metrics"),
        "NoSuchEntity",
    ))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), role_arn

    group_name = ctx.unique_name("sim2real-xsvc-pzrep-dg-")[:63]
    group_arn = pz.create_dataset_group(name=group_name, tags=_TAGS)["datasetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=group_arn: _delete_and_wait(
        lambda: pz.delete_dataset_group(datasetGroupArn=a),
        lambda: pz.describe_dataset_group(datasetGroupArn=a), "dataset group"),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset-group/{re.escape(group_name)}",
        group_arn,
    ), group_arn
    _until(lambda: _status(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn), "datasetGroup"),
           lambda s: s == "ACTIVE", limit_s=_cap(ctx, _SETUP_WAIT_S), label="dataset group ACTIVE")

    schema_name = ctx.unique_name("sim2real-xsvc-pzrep-sch-")[:63]
    schema_arn = pz.create_schema(name=schema_name, schema=_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: pz.delete_schema(schemaArn=a), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:schema/{re.escape(schema_name)}",
        schema_arn,
    ), schema_arn
    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-pzrep-ds-")[:63], datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions", tags=_TAGS,
    )["datasetArn"]
    ctx.on_cleanup(_teardown(lambda a=dataset_arn: _delete_and_wait(
        lambda: pz.delete_dataset(datasetArn=a),
        lambda: pz.describe_dataset(datasetArn=a), "dataset"),
        "ResourceNotFoundException"))
    # A dataset is named in its ARN by its dataset group and its type.
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset/{re.escape(group_name)}/INTERACTIONS",
        dataset_arn,
    ), dataset_arn
    _until(lambda: _status(lambda: pz.describe_dataset(datasetArn=dataset_arn), "dataset"),
           lambda s: s == "ACTIVE", limit_s=_cap(ctx, _SETUP_WAIT_S), label="dataset ACTIVE")

    report_path = f"s3://{bucket}/{_REPORT_PREFIX}"
    attribution_name = ctx.unique_name("sim2real-xsvc-pzrep-ma-")[:63]
    attribution_arn = _role_settled(lambda: pz.create_metric_attribution(
        name=attribution_name,
        datasetGroupArn=group_arn,
        metrics=[{"eventType": _COUNTED_EVENT, "metricName": _METRIC, "expression": _EXPRESSION}],
        metricsOutputConfig={"roleArn": role_arn, "s3DataDestination": {"path": report_path}},
    ))["metricAttributionArn"]
    ctx.on_cleanup(_teardown(lambda a=attribution_arn: _delete_and_wait(
        lambda: pz.delete_metric_attribution(metricAttributionArn=a),
        lambda: pz.describe_metric_attribution(metricAttributionArn=a), "metric attribution"),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:metric-attribution/{re.escape(attribution_name)}",
        attribution_arn,
    ), attribution_arn
    _until(lambda: _status(lambda: pz.describe_metric_attribution(metricAttributionArn=attribution_arn),
                           "metricAttribution"),
           lambda s: s == "ACTIVE", limit_s=_cap(ctx, _SETUP_WAIT_S), label="metric attribution ACTIVE")

    job_name = ctx.unique_name("sim2real-xsvc-pzrep-imp-")[:63]
    job_arn = _role_settled(lambda: pz.create_dataset_import_job(
        jobName=job_name, datasetArn=dataset_arn, roleArn=role_arn, importMode="FULL",
        dataSource={"dataLocation": f"s3://{bucket}/input/interactions.csv"},
        publishAttributionMetricsToS3=True, tags=_TAGS,
    ))["datasetImportJobArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset-import-job/{re.escape(job_name)}",
        job_arn,
    ), job_arn
    _until(lambda: _status(lambda: pz.describe_dataset_import_job(datasetImportJobArn=job_arn), "datasetImportJob"),
           lambda s: s == "ACTIVE", limit_s=_cap(ctx, _IMPORT_WAIT_S), label="import job ACTIVE")
    job = pz.describe_dataset_import_job(datasetImportJobArn=job_arn)["datasetImportJob"]
    assert job["publishAttributionMetricsToS3"] is True, (
        f"the import job describes publishAttributionMetricsToS3 as {job.get('publishAttributionMetricsToS3')!r}"
    )

    keys = _until(lambda: _report_keys(s3, bucket), bool, limit_s=_cap(ctx, _REPORT_WAIT_S),
                  label=f"an AggregatedAttributionMetrics report under {report_path}")
    rows, headers = [], []
    for key in keys:
        text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
        reader = csv.DictReader(io.StringIO(text))
        headers.append(reader.fieldnames)
        rows += list(reader)
    assert all(h == _REPORT_COLUMNS for h in headers), f"report headers {headers!r}, expected {_REPORT_COLUMNS!r}"
    assert rows, f"the report objects {len(keys)} hold no data rows"
    # Only the metric's event type is reported, named in upper case; events carrying no attribution
    # source are reported under SOURCE_NAME_UNDEFINED, and the counts add up to the imported events.
    seen = {
        "metric": sorted({r["METRIC_NAME"] for r in rows}),
        "event_type": sorted({r["EVENT_TYPE"] for r in rows}),
        "function": sorted({r["MATH_FUNCTION"] for r in rows}),
        "source": sorted({r["EVENT_ATTRIBUTION_SOURCE"] for r in rows}),
        "total": sum(float(r["VALUE"]) for r in rows),
    }
    expected = {
        "metric": [_METRIC],
        "event_type": [_COUNTED_EVENT.upper()],
        "function": [_EXPRESSION],
        "source": ["SOURCE_NAME_UNDEFINED"],
        "total": float(len(counted_rows)),
    }
    assert seen == expected, (
        f"report rows summarise as {seen!r}, expected {expected!r} ({_OTHER_EVENT!r} events are not a metric)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
