"""cfn-bucket-access-control-canned-acl-reaches-the-bucket-acl."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-bucket-access-control-canned-acl-reaches-the-bucket-acl"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"


def _wait(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(4)


def _delete_stack(cf, stack_id: str):
    def run_delete() -> None:
        cf.delete_stack(StackName=stack_id)
        status = _wait(cf, stack_id)["StackStatus"]
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")
    return run_delete


_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
        "AccessControl": "LogDeliveryWrite",
        "OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]},
    }}},
    "Outputs": {"Name": {"Value": {"Ref": "Bucket"}}},
})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket deployed with AccessControl LogDeliveryWrite (ACLs enabled by ObjectWriter
    ownership) grants the log delivery group WRITE and READ_ACP in its bucket ACL.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack_name = ctx.unique_name("sim2real-behav-cfnacl-")
    stack_id = cf.create_stack(StackName=stack_name, TemplateBody=_TEMPLATE,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(_delete_stack(cf, stack_id))
    stack = _wait(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"create ended {stack['StackStatus']!r}"
    bucket = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["Name"]

    ownership = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert ownership == [{"ObjectOwnership": "ObjectWriter"}], f"ownership read back {ownership!r}"
    grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
    log_perms = sorted(g["Permission"] for g in grants if g["Grantee"].get("URI") == _LOG_DELIVERY)
    assert log_perms == ["READ_ACP", "WRITE"], (
        f"the log delivery group holds {log_perms!r} in the deployed bucket's ACL {grants!r}; "
        "AccessControl LogDeliveryWrite grants it WRITE and READ_ACP"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
