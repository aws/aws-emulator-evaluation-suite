"""dataset-import-and-export-jobs-listed-with-exported-users."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-import-and-export-jobs-listed-with-exported-users"
GROUP = "dataset-jobs"
SERVICES = ["personalize"]

_IMPORT_WAIT_S = 780.0
_EXPORT_WAIT_S = 780.0
_RESOURCE_WAIT_S = 240.0
_TAG = {"tagKey": "sim2real", "tagValue": CHECK}
_JOB_ARN_RE = r"^arn:aws[a-z-]*:personalize:{region}:{account}:{kind}/{name}$"
_USERS_SCHEMA = json.dumps({
    "type": "record",
    "name": "Users",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "PLAN", "type": "string", "categorical": True},
    ],
    "version": "1.0",
})
_ITEMS_SCHEMA = json.dumps({
    "type": "record",
    "name": "Items",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "ITEM_ID", "type": "string"},
        {"name": "GENRE", "type": "string", "categorical": True},
    ],
    "version": "1.0",
})


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, held under the runner's remaining time with a 20 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 30.0))


def _wait_for(read, done, *, timeout_s, what, max_delay_s=10.0):
    """Re-read with backoff until done(value) holds; raise naming the last value when timeout_s runs out."""
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(min(delay, max(1.0, deadline - time.monotonic())))
        delay = min(delay * 2, max_delay_s)


def _gone(read, not_found, *, timeout_s, what):
    """Wait until read() raises the resource's own not-found code."""
    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return True
            raise
        return False

    _wait_for(probe, bool, timeout_s=timeout_s, what=f"{what} deleted")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _job_status(describe, key, arn_key, arn):
    job = describe(**{arn_key: arn})[key]
    if job["status"] == "CREATE FAILED":
        raise AssertionError(f"{key} ended CREATE FAILED: {job.get('failureReason')!r}")
    return job["status"]


def _listed(paginator, arg, value, items_key):
    return [j for page in paginator.paginate(**{arg: value}) for j in page[items_key]]


def _exported_rows(s3, bucket, prefix, id_column):
    """Every CSV row under prefix that carries id_column, read back from the bucket."""
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            rows += [r for r in csv.DictReader(io.StringIO(text)) if id_column in r]
    return rows


def _create_job_after_role_propagates(create):
    """A role created moments ago may not be assumable yet; retry that refusal a bounded number of times."""
    delay = 2.0
    for attempt in range(8):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "role" not in err.get("Message", "").lower() or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Dataset import and export jobs filtered by a dataset's ARN list only that dataset's jobs,
    not those of a sibling dataset in the same group, and each export writes back exactly the
    records its import loaded.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_ListDatasetImportJobs.html
    """
    personalize = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-behav-pz-").lower()[:63].rstrip("-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    def _empty_bucket():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})

    ctx.on_cleanup(_teardown(_empty_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }))

    user_ids = [f"member-{n:03d}" for n in range(1, 31)]
    plans = ("basic", "plus", "family")
    users_body = "USER_ID,PLAN\n" + "".join(f"{u},{plans[i % 3]}\n" for i, u in enumerate(user_ids))
    s3.put_object(Bucket=bucket, Key="input/users.csv", Body=users_body.encode())

    item_ids = [f"title-{n:03d}" for n in range(1, 21)]
    genres = ("drama", "comedy")
    items_body = "ITEM_ID,GENRE\n" + "".join(f"{t},{genres[i % 2]}\n" for i, t in enumerate(item_ids))
    s3.put_object(Bucket=bucket, Key="input/items.csv", Body=items_body.encode())

    role_name = ctx.unique_name("sim2real-behav-pz-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="dataset-bucket-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="dataset-bucket-access"),
        "NoSuchEntity",
    ))
    # fixed-wait: IAM exposes no signal that a new role's inline policy is effective; the job
    # reads the bucket asynchronously, so the grant must be in place before the job is created.
    time.sleep(15)

    group_name = ctx.unique_name("sim2real-behav-pz-dg-")[:63]
    group_arn = personalize.create_dataset_group(name=group_name, tags=[_TAG])["datasetGroupArn"]

    def _delete_group():
        personalize.delete_dataset_group(datasetGroupArn=group_arn)
        _gone(lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn),
              "ResourceNotFoundException", timeout_s=_RESOURCE_WAIT_S, what="dataset group")

    ctx.on_cleanup(_teardown(_delete_group, "ResourceNotFoundException"))
    assert re.match(_JOB_ARN_RE.format(region=ctx.region, account=account, kind="dataset-group",
                                       name=re.escape(group_name)), group_arn), group_arn
    _wait_for(lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
              lambda s: s == "ACTIVE", timeout_s=_budget_s(ctx, _RESOURCE_WAIT_S), what="dataset group ACTIVE")

    def _make_dataset(label, schema_body, dataset_type):
        """Create a schema and a dataset of dataset_type in the group, both deleted at the end."""
        schema_name = ctx.unique_name(f"sim2real-behav-pz-sch-{label}-")[:63]
        schema_arn = personalize.create_schema(name=schema_name, schema=schema_body)["schemaArn"]
        ctx.on_cleanup(_teardown(lambda: personalize.delete_schema(schemaArn=schema_arn),
                                 "ResourceNotFoundException"))
        dataset_arn = personalize.create_dataset(
            name=ctx.unique_name(f"sim2real-behav-pz-ds-{label}-")[:63], datasetGroupArn=group_arn,
            schemaArn=schema_arn, datasetType=dataset_type, tags=[_TAG],
        )["datasetArn"]

        def _delete_dataset():
            personalize.delete_dataset(datasetArn=dataset_arn)
            _gone(lambda: personalize.describe_dataset(datasetArn=dataset_arn),
                  "ResourceNotFoundException", timeout_s=_RESOURCE_WAIT_S, what=f"{label} dataset")

        ctx.on_cleanup(_teardown(_delete_dataset, "ResourceNotFoundException"))
        _wait_for(lambda: personalize.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
                  lambda s: s == "ACTIVE", timeout_s=_budget_s(ctx, _RESOURCE_WAIT_S),
                  what=f"{label} dataset ACTIVE")
        return dataset_arn

    users_arn = _make_dataset("users", _USERS_SCHEMA, "Users")
    items_arn = _make_dataset("items", _ITEMS_SCHEMA, "Items")
    assert users_arn != items_arn, "the two datasets share one ARN"

    def _start_import(label, dataset_arn):
        name = ctx.unique_name(f"sim2real-behav-pz-imp-{label}-")[:63]
        arn = _create_job_after_role_propagates(lambda: personalize.create_dataset_import_job(
            jobName=name, datasetArn=dataset_arn, roleArn=role_arn, importMode="FULL",
            dataSource={"dataLocation": f"s3://{bucket}/input/{label}.csv"}, tags=[_TAG],
        ))["datasetImportJobArn"]
        assert re.match(_JOB_ARN_RE.format(region=ctx.region, account=account, kind="dataset-import-job",
                                           name=re.escape(name)), arn), arn
        return name, arn

    users_import = _start_import("users", users_arn)
    items_import = _start_import("items", items_arn)
    _wait_for(lambda: [_job_status(personalize.describe_dataset_import_job, "datasetImportJob",
                                   "datasetImportJobArn", arn) for _, arn in (users_import, items_import)],
              lambda states: states == ["ACTIVE", "ACTIVE"], timeout_s=_budget_s(ctx, _IMPORT_WAIT_S),
              what="both import jobs ACTIVE", max_delay_s=30.0)

    import_pages = personalize.get_paginator("list_dataset_import_jobs")
    for dataset_arn, (name, arn) in ((users_arn, users_import), (items_arn, items_import)):
        imports = _listed(import_pages, "datasetArn", dataset_arn, "datasetImportJobs")
        assert [(j["datasetImportJobArn"], j["jobName"], j["status"], j.get("importMode")) for j in imports] == [
            (arn, name, "ACTIVE", "FULL")
        ], f"ListDatasetImportJobs filtered to the dataset of job {name!r} returned {imports!r}"
        assert imports[0]["lastUpdatedDateTime"] >= imports[0]["creationDateTime"], imports[0]

    def _start_export(label, dataset_arn):
        name = ctx.unique_name(f"sim2real-behav-pz-exp-{label}-")[:63]
        arn = personalize.create_dataset_export_job(
            jobName=name, datasetArn=dataset_arn, roleArn=role_arn, ingestionMode="BULK",
            jobOutput={"s3DataDestination": {"path": f"s3://{bucket}/export/{label}/"}}, tags=[_TAG],
        )["datasetExportJobArn"]
        assert re.match(_JOB_ARN_RE.format(region=ctx.region, account=account, kind="dataset-export-job",
                                           name=re.escape(name)), arn), arn
        return name, arn

    users_export = _start_export("users", users_arn)
    items_export = _start_export("items", items_arn)
    _wait_for(lambda: [_job_status(personalize.describe_dataset_export_job, "datasetExportJob",
                                   "datasetExportJobArn", arn) for _, arn in (users_export, items_export)],
              lambda states: states == ["ACTIVE", "ACTIVE"], timeout_s=_budget_s(ctx, _EXPORT_WAIT_S),
              what="both export jobs ACTIVE", max_delay_s=30.0)

    export_pages = personalize.get_paginator("list_dataset_export_jobs")
    for dataset_arn, (name, arn) in ((users_arn, users_export), (items_arn, items_export)):
        exports = _listed(export_pages, "datasetArn", dataset_arn, "datasetExportJobs")
        assert [(j["datasetExportJobArn"], j["jobName"], j["status"]) for j in exports] == [
            (arn, name, "ACTIVE")
        ], f"ListDatasetExportJobs filtered to the dataset of job {name!r} returned {exports!r}"

    exported_users = _exported_rows(s3, bucket, "export/users/", "USER_ID")
    assert {r["USER_ID"]: r["PLAN"] for r in exported_users} == {
        u: plans[i % 3] for i, u in enumerate(user_ids)
    } and len(exported_users) == len(user_ids), f"users export rows differ from the import: {exported_users!r}"
    exported_items = _exported_rows(s3, bucket, "export/items/", "ITEM_ID")
    assert {r["ITEM_ID"]: r["GENRE"] for r in exported_items} == {
        t: genres[i % 2] for i, t in enumerate(item_ids)
    } and len(exported_items) == len(item_ids), f"items export rows differ from the import: {exported_items!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
