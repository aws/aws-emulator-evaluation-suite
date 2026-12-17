"""basic-selector-naming-an-ses-configuration-set-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-selector-naming-an-ses-configuration-set-rejected"
GROUP = "event-selectors"
SERVICES = ["cloudtrail", "ses"]

_SES_TYPE = "AWS::SES::ConfigurationSet"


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
    raise AssertionError(f"expected PutEventSelectors to be refused, but it returned {result!r}")


def _empty_bucket_and_delete(s3, bucket):
    """Delete every object, then the bucket; a trail that never logged leaves at most a marker."""
    page = s3.list_objects_v2(Bucket=bucket)
    keys = [o["Key"] for o in page.get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    s3.delete_bucket(Bucket=bucket)


def _selectors_now(ct, trail_arn):
    got = ct.get_event_selectors(TrailName=trail_arn)
    return got.get("EventSelectors"), got.get("AdvancedEventSelectors")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A basic event selector refuses an SES configuration set as a data resource, keeping the trail's
    selectors, while an advanced selector on the same resource type and ARN is stored as sent.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-additional-cli-commands.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/logging-using-cloudtrail.html
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert partition.startswith("aws"), f"caller ARN partition: expected aws*, actual {partition!r}"
    ses = ctx.client("ses")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")

    config_set = ctx.unique_name("sim2real-xsvc-ctcs-")
    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(
        _teardown(
            lambda: ses.delete_configuration_set(ConfigurationSetName=config_set),
            "ConfigurationSetDoesNotExist",
        )
    )
    described = ses.describe_configuration_set(ConfigurationSetName=config_set)
    assert described["ConfigurationSet"]["Name"] == config_set, (
        f"DescribeConfigurationSet name: expected {config_set!r}, actual {described['ConfigurationSet']!r}"
    )
    config_set_arn = f"arn:{partition}:ses:{ctx.region}:{ctx.account}:configuration-set/{config_set}"

    bucket = ctx.unique_name("sim2real-xsvc-ctcs-").lower()
    trail = ctx.unique_name("sim2real-xsvc-ctcs-")
    trail_arn_form = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
                        "Condition": {"StringEquals": {"aws:SourceArn": trail_arn_form}},
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                        "Condition": {
                            "StringEquals": {
                                "s3:x-amz-acl": "bucket-owner-full-control",
                                "aws:SourceArn": trail_arn_form,
                            }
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
    assert trail_arn == trail_arn_form, f"CreateTrail TrailARN: expected {trail_arn_form!r}, actual {trail_arn!r}"

    # Positive control: the legal neighbour, a basic selector naming a supported data resource type.
    s3_prefix = f"arn:{partition}:s3:::{bucket}/"
    control = [
        {
            "ReadWriteType": "WriteOnly",
            "IncludeManagementEvents": False,
            "DataResources": [{"Type": "AWS::S3::Object", "Values": [s3_prefix]}],
        }
    ]
    ct.put_event_selectors(TrailName=trail_arn, EventSelectors=control)
    before_basic, before_advanced = _selectors_now(ct, trail_arn)
    assert before_advanced is None, f"basic selectors in place, yet AdvancedEventSelectors is {before_advanced!r}"
    assert len(before_basic) == 1, f"expected one stored basic selector, actual {before_basic!r}"
    stored = before_basic[0]
    assert stored["ReadWriteType"] == "WriteOnly" and stored["IncludeManagementEvents"] is False, (
        f"the stored basic selector does not match what was sent: {stored!r}"
    )
    assert stored["DataResources"] == control[0]["DataResources"], (
        f"stored DataResources: expected {control[0]['DataResources']!r}, actual {stored['DataResources']!r}"
    )

    # The one break: the same basic selector naming the SES configuration set instead.
    broken = [
        {
            "ReadWriteType": "WriteOnly",
            "IncludeManagementEvents": False,
            "DataResources": [{"Type": _SES_TYPE, "Values": [config_set_arn]}],
        }
    ]
    code, message = _refusal(lambda: ct.put_event_selectors(TrailName=trail_arn, EventSelectors=broken))
    assert (code, message) == ("InvalidEventSelectorsException", "Value AWS::SES::ConfigurationSet for DataResources.Type is invalid."), (
        f"basic selector naming {_SES_TYPE}: actual code {code!r}, message {message!r}"
    )
    after_basic, after_advanced = _selectors_now(ct, trail_arn)
    assert (after_basic, after_advanced) == (before_basic, before_advanced), (
        "the refused write changed the trail's selectors: before "
        f"{(before_basic, before_advanced)!r}, after {(after_basic, after_advanced)!r}"
    )

    # The same resource type and ARN through an advanced selector is accepted and replaces the basic one.
    advanced = [
        {
            "Name": "ses configuration set data events",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": [_SES_TYPE]},
                {"Field": "resources.ARN", "Equals": [config_set_arn]},
            ],
        }
    ]
    put = ct.put_event_selectors(TrailName=trail_arn, AdvancedEventSelectors=advanced)
    assert put["TrailARN"] == trail_arn, f"PutEventSelectors TrailARN: expected {trail_arn!r}, actual {put['TrailARN']!r}"
    final_basic, final_advanced = _selectors_now(ct, trail_arn)
    assert final_basic is None, f"advanced selectors must replace the basic ones; EventSelectors is {final_basic!r}"

    def _normal(selectors):
        return sorted(
            (
                s.get("Name"),
                sorted((f["Field"], tuple(f.get("Equals", []))) for f in s["FieldSelectors"]),
            )
            for s in selectors or []
        )

    assert _normal(final_advanced) == _normal(advanced), (
        f"stored AdvancedEventSelectors: expected {advanced!r}, actual {final_advanced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
