"""validate-template-url-object-one-byte-over-1mb-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-template-url-object-one-byte-over-1mb-rejected"
GROUP = "template-limits"
SERVICES = ["cloudformation", "s3"]

_LIMIT = 1_000_000


def _sized_template(description: str, size: int) -> bytes:
    """A JSON template of exactly ``size`` bytes, padded through one resource's Metadata."""

    def render(pad: str) -> bytes:
        doc = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Description": description,
            "Parameters": {"Flavor": {"Type": "String", "Default": "plain"}},
            "Resources": {
                "Slot": {"Type": "AWS::CloudFormation::WaitConditionHandle", "Metadata": {"Fill": pad}}
            },
        }
        return json.dumps(doc, separators=(",", ":")).encode("ascii")

    body = render("z" * (size - len(render(""))))
    assert len(body) == size, f"built a {len(body)}-byte template, wanted {size}"
    return body


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _drop_bucket(s3, bucket: str, keys: list[str]) -> None:
    try:
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateTemplate and GetTemplateSummary read an S3 template of exactly 1,000,000 bytes,
    and refuse the same template grown by one byte with ValidationError.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html"""
    s3 = ctx.client("s3")
    cfn = ctx.client("cloudformation")
    bucket = ctx.unique_name("sim2real-behav-cfnurl-").lower()
    keys = ["at-limit.json", "over-limit.json"]

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket, keys))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    at_limit, over_limit = (f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{k}" for k in keys)
    s3.put_object(Bucket=bucket, Key=keys[0], Body=_sized_template("exactly at the limit", _LIMIT))
    s3.put_object(Bucket=bucket, Key=keys[1], Body=_sized_template("one byte past it", _LIMIT + 1))
    stored = s3.head_object(Bucket=bucket, Key=keys[1])["ContentLength"]
    assert stored == _LIMIT + 1, f"the over-limit object holds {stored!r} bytes"

    checked = cfn.validate_template(TemplateURL=at_limit)
    assert checked.get("Description") == "exactly at the limit", f"ValidateTemplate read {checked!r}"
    params = [(p["ParameterKey"], p.get("DefaultValue")) for p in checked.get("Parameters", [])]
    assert params == [("Flavor", "plain")], f"ValidateTemplate listed parameters {params!r}"

    summary = cfn.get_template_summary(TemplateURL=at_limit)
    assert summary.get("ResourceTypes") == ["AWS::CloudFormation::WaitConditionHandle"], (
        f"GetTemplateSummary listed resource types {summary.get('ResourceTypes')!r}"
    )
    assert summary.get("Description") == "exactly at the limit", f"GetTemplateSummary read {summary!r}"

    want = ("ValidationError", f"Template may not exceed {_LIMIT} bytes in size.")
    got = _refusal(lambda: cfn.validate_template(TemplateURL=over_limit))
    assert got == want, f"ValidateTemplate on the over-limit object: expected {want!r}, got {got!r}"
    got = _refusal(lambda: cfn.get_template_summary(TemplateURL=over_limit))
    assert got == want, f"GetTemplateSummary on the over-limit object: expected {want!r}, got {got!r}"

    again = cfn.validate_template(TemplateURL=at_limit)
    assert again.get("Description") == "exactly at the limit", f"the at-limit object now reads {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
