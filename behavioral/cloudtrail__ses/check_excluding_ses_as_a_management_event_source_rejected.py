"""excluding-ses-as-a-management-event-source-rejected."""

from __future__ import annotations

import gzip
import io
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "excluding-ses-as-a-management-event-source-rejected"
GROUP = "event-selectors"
SERVICES = ["cloudtrail", "ses"]

_DELIVERY_BUDGET_S = 900.0
_ROUND_INTERVAL_S = 90.0
_MAX_ROUNDS = 8
_POLL_CAP_S = 15.0
_DRAIN_BUDGET_S = 45.0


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _empty_and_delete(s3, bucket):
    """Delete every object and then the bucket, retrying a late log file until a deadline."""
    deadline = time.monotonic() + _DRAIN_BUDGET_S
    while True:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [o["Key"] for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
        time.sleep(2.0)


def _stop(ct, trail_arn):
    try:
        ct.stop_logging(Name=trail_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TrailNotFoundException":
            raise


def _records(s3, bucket, read_keys, out):
    """Append the records of every log file not read yet to ``out``."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="AWSLogs/"):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in read_keys or not key.endswith(".json.gz"):
                continue
            read_keys.add(key)
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as fh:
                out.extend(json.loads(fh.read().decode("utf-8")).get("Records", []))
    return out


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """ExcludeManagementEventSources refuses ses.amazonaws.com and keeps the stored KMS exclusion, and
    the trail then still delivers SES template writes as management events.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_EventSelector.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/logging-using-cloudtrail.html
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert partition.startswith("aws"), f"caller ARN partition: expected aws*, actual {partition!r}"
    ses = ctx.client("ses")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")

    bucket = ctx.unique_name("sim2real-xsvc-ctex-").lower()
    trail = ctx.unique_name("sim2real-xsvc-ctex-")
    expected_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"aws:SourceArn": expected_arn}
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:GetBucketAcl",
                        "Resource": f"arn:{partition}:s3:::{bucket}",
                        "Condition": {"StringEquals": only_this_trail},
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                        "Condition": {
                            "StringEquals": {**only_this_trail, "s3:x-amz-acl": "bucket-owner-full-control"}
                        },
                    },
                ],
            }
        ),
    )
    trail_arn = ct.create_trail(
        Name=trail,
        S3BucketName=bucket,
        IsMultiRegionTrail=False,
        IncludeGlobalServiceEvents=False,
        TagsList=[{"Key": "sim2real", "Value": CHECK}],
    )["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail_arn), "TrailNotFoundException"))
    assert trail_arn == expected_arn, f"CreateTrail TrailARN: expected {expected_arn!r}, actual {trail_arn!r}"

    # Positive control: the documented exclusion value is accepted and stored.
    kms_only = [{"ReadWriteType": "All", "IncludeManagementEvents": True, "ExcludeManagementEventSources": ["kms.amazonaws.com"]}]
    ct.put_event_selectors(TrailName=trail_arn, EventSelectors=kms_only)
    stored = ct.get_event_selectors(TrailName=trail_arn)["EventSelectors"]
    assert [s["ExcludeManagementEventSources"] for s in stored] == [["kms.amazonaws.com"]], (
        f"stored exclusion: expected [['kms.amazonaws.com']], actual {stored!r}"
    )

    # The one break: the same selector excluding SES instead of KMS.
    ses_excluded = [{**kms_only[0], "ExcludeManagementEventSources": ["ses.amazonaws.com"]}]
    refused = _refusal(lambda: ct.put_event_selectors(TrailName=trail_arn, EventSelectors=ses_excluded))
    assert refused == (
        "InvalidEventSelectorsException",
        "Value ses.amazonaws.com for ExcludeManagementEventSources is invalid.",
    ), f"excluding ses.amazonaws.com: actual {refused!r}"
    after = ct.get_event_selectors(TrailName=trail_arn)["EventSelectors"]
    assert after == stored, f"the refused write changed the stored selectors: before {stored!r}, after {after!r}"

    ct.start_logging(Name=trail_arn)
    ctx.on_cleanup(lambda: _stop(ct, trail_arn))
    logging = ct.get_trail_status(Name=trail_arn).get("IsLogging")
    assert logging is True, f"IsLogging after StartLogging: expected True, actual {logging!r}"

    # SES management events are not excluded: a template write reaches the trail's bucket. Writes
    # made just after StartLogging may not be captured, so each round uses a fresh template.
    read_keys: set[str] = set()
    records: list[dict] = []
    names: list[str] = []
    hit = []
    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else max(5.0, min(_DELIVERY_BUDGET_S, left - 120.0))
    deadline = time.monotonic() + budget
    next_round = time.monotonic()
    polls = 0
    while not hit:
        if time.monotonic() >= next_round and len(names) < _MAX_ROUNDS:
            name = ctx.unique_name("sim2real-xsvc-ctex-")
            ses.create_template(Template={"TemplateName": name, "SubjectPart": name, "TextPart": "text"})
            ctx.on_cleanup(_teardown(lambda n=name: ses.delete_template(TemplateName=n), "TemplateDoesNotExist"))
            names.append(name)
            next_round = time.monotonic() + _ROUND_INTERVAL_S
        _records(s3, bucket, read_keys, records)
        hit = [
            r
            for r in records
            if r.get("eventSource") == "ses.amazonaws.com"
            and r.get("eventName") == "CreateTemplate"
            and any(n in json.dumps(r.get("requestParameters") or {}) for n in names)
        ]
        if not hit:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"none of {len(names)} SES CreateTemplate calls reached the trail within {budget:.0f}s; "
                    f"{len(records)} records delivered"
                )
            time.sleep(min(_POLL_CAP_S, 2.0 * 1.5**polls))  # backs off: log files arrive every few minutes
            polls += 1
    rec = hit[0]
    assert (rec.get("eventCategory"), rec.get("managementEvent"), rec.get("readOnly")) == ("Management", True, False), (
        "CreateTemplate record: expected ('Management', True, False), actual "
        f"{(rec.get('eventCategory'), rec.get('managementEvent'), rec.get('readOnly'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
