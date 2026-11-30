"""deploy-bucket-intelligent-tiering-both-archive-tiers-land-and-an-unknown-tier-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-intelligent-tiering-both-archive-tiers-land-and-an-unknown-tier-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

# The documented minimum days for each of the two access tiers the configuration admits.
_TIERS = [{"AccessTier": "ARCHIVE_ACCESS", "Days": 90},
          {"AccessTier": "DEEP_ARCHIVE_ACCESS", "Days": 180}]


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; it raises itself when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _tiering_ids(s3, bucket: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket, **({"ContinuationToken": token} if token else {})}
        page = s3.list_bucket_intelligent_tiering_configurations(**kwargs)
        ids += [c["Id"] for c in page.get("IntelligentTieringConfigurationList", [])]
        if not page.get("IsTruncated"):
            return sorted(ids)
        token = page["NextContinuationToken"]


def _by_tier(tierings: list[dict]) -> list[dict]:
    return sorted(tierings, key=lambda t: t["AccessTier"])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket template's Intelligent-Tiering configuration lands in S3 with both archive tiers at
    their minimum days, and S3 refuses a configuration naming any other tier while a legal one lands.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-itstk-")
    bucket = ctx.unique_name("sim2real-xsvc-itbkt-")

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Tiered": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "IntelligentTieringConfigurations": [{
                    "Id": "cold-path", "Status": "Enabled", "Prefix": "cold/", "Tierings": _TIERS,
                }],
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
        },
    }
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )

    conf = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="cold-path")["IntelligentTieringConfiguration"]
    assert conf["Status"] == "Enabled", f"status was {conf['Status']!r}"
    assert conf["Filter"] == {"Prefix": "cold/"}, f"filter was {conf['Filter']!r}"
    assert _by_tier(conf["Tierings"]) == _by_tier(_TIERS), (
        f"S3 tierings were {conf['Tierings']!r}, expected {_TIERS!r}"
    )

    def _put(tier: str) -> dict:
        return s3.put_bucket_intelligent_tiering_configuration(
            Bucket=bucket, Id="extra-path",
            IntelligentTieringConfiguration={
                "Id": "extra-path", "Status": "Enabled", "Filter": {"Prefix": "extra/"},
                "Tierings": [{"AccessTier": tier, "Days": 90}],
            },
        )

    got = _refused(lambda: _put("GLACIER_ACCESS"))
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate "
                   "against our published schema"), f"an unknown access tier gave {got!r}"
    ids = _tiering_ids(s3, bucket)
    assert ids == ["cold-path"], f"the refused configuration must not be stored; ids are {ids!r}"

    _put("ARCHIVE_ACCESS")
    ids = _tiering_ids(s3, bucket)
    assert ids == ["cold-path", "extra-path"], f"the legal neighbour did not land; ids are {ids!r}"
    extra = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="extra-path")["IntelligentTieringConfiguration"]
    assert extra["Tierings"] == [{"AccessTier": "ARCHIVE_ACCESS", "Days": 90}], (
        f"the legal configuration read back as {extra['Tierings']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
