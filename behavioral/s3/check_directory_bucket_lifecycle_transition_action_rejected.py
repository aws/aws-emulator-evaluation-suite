"""directory-bucket-lifecycle-transition-action-rejected."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-transition-action-rejected"
GROUP = "directory-bucket-lifecycle"
SERVICES = ["s3"]

# Zone IDs that offer S3 Express One Zone, per Region; a zone ID names the same physical zone in
# every account.
EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
}

EXPIRE_RULE = {
    "ID": "expire-scratch",
    "Status": "Enabled",
    "Filter": {"Prefix": "scratch/"},
    "Expiration": {"Days": 3},
    "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1},
}
TRANSITION_RULE = {
    "ID": "archive-reports",
    "Status": "Enabled",
    "Filter": {"Prefix": "reports/"},
    "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}],
}


def _gone_ok(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_directory_bucket(s3_objects, s3_bucket_ops, name):
    for page in s3_objects.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents", []):
            s3_objects.delete_object(Bucket=name, Key=item["Key"])
    s3_bucket_ops.delete_bucket(Bucket=name)


def _drop_general_bucket(s3, name):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _rules(s3, bucket):
    """The bucket's lifecycle rules as read back, keyed by rule ID."""
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    return {r["ID"]: r for r in rules}


def _assert_only_expire_rule(rules, when):
    assert sorted(rules) == ["expire-scratch"], (
        f"{when}, the directory bucket's rule IDs read back as {sorted(rules)!r}"
    )
    rule = rules["expire-scratch"]
    assert "Transitions" not in rule, (
        f"{when}, the directory bucket's rule carries Transitions {rule['Transitions']!r}"
    )
    assert rule == EXPIRE_RULE, f"{when}, the directory bucket's rule read back as {rule!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket takes a lifecycle expiration rule but refuses a rule with a transition
    action, keeping its prior configuration; a general-purpose bucket accepts the same rule.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-lifecycle.html
    """
    zones = EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs are listed for region {ctx.region!r}"
    s3 = ctx.client("s3")
    bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    base = ctx.unique_name("sim2real-dblc-")
    directory = None
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            bucket_ops.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda n=name: _gone_ok(
            lambda: _drop_directory_bucket(s3, bucket_ops, n), "NoSuchBucket"))
        directory = name
        break
    assert directory, f"no zone in {ctx.region!r} accepted a directory bucket: {refused!r}"

    general = ctx.unique_name("sim2real-dblc-gp-")
    create = {"Bucket": general}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _gone_ok(lambda: _drop_general_bucket(s3, general), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=general, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Positive control: expiration and multipart abort are lifecycle actions a directory bucket has.
    bucket_ops.put_bucket_lifecycle_configuration(
        Bucket=directory, LifecycleConfiguration={"Rules": [EXPIRE_RULE]}
    )
    _assert_only_expire_rule(_rules(bucket_ops, directory), "after the expiration rule was put")

    # Break one thing: add a rule whose only action is a storage-class transition.
    code, message = _refusal(lambda: bucket_ops.put_bucket_lifecycle_configuration(
        Bucket=directory, LifecycleConfiguration={"Rules": [EXPIRE_RULE, TRANSITION_RULE]}
    ))
    assert (code, message) == (
        "NotImplemented", "Transition rules are not supported in S3 Express lifecycle configurations."
    ), f"a transition rule on a directory bucket answered {(code, message)!r}"

    # Effect absent: the configuration is still the one the positive control wrote.
    _assert_only_expire_rule(_rules(bucket_ops, directory), "after the transition rule was refused")

    # Legal neighbour: the identical two-rule configuration on a general-purpose bucket.
    s3.put_bucket_lifecycle_configuration(
        Bucket=general, LifecycleConfiguration={"Rules": [EXPIRE_RULE, TRANSITION_RULE]}
    )
    rules = _rules(s3, general)
    assert sorted(rules) == ["archive-reports", "expire-scratch"], (
        f"the general-purpose bucket's rules read back as {sorted(rules)!r}"
    )
    transitions = rules["archive-reports"].get("Transitions")
    assert transitions == [{"Days": 30, "StorageClass": "STANDARD_IA"}], (
        f"the general-purpose bucket's transition read back as {transitions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
