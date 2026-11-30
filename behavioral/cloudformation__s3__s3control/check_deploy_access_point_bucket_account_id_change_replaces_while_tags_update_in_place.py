"""deploy-access-point-bucket-account-id-change-replaces-while-tags-update-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-access-point-bucket-account-id-change-replaces-while-tags-update-in-place'
GROUP = 'deploy'
SERVICES = ['cloudformation', 's3', 's3control']

_KEY = "probe/after-replacement.txt"


def _template(bucket: str, stage: str, pin_owner: bool) -> str:
    props = {"Bucket": {"Ref": "Vault"}, "Tags": [{"Key": "stage", "Value": stage}]}
    if pin_owner:
        props["BucketAccountId"] = {"Ref": "AWS::AccountId"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vault": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Entry": {"Type": "AWS::S3::AccessPoint", "Properties": props},
        },
        "Outputs": {
            "EntryName": {"Value": {"Ref": "Entry"}},
            "EntryAlias": {"Value": {"Fn::GetAtt": ["Entry", "Alias"]}},
        },
    })


def _tear_down(cfn, stack_id: str) -> None:
    """Delete the stack, waiting for DELETE_COMPLETE so the access point is gone first."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _preview(ctx, cfn, stack_id: str, body: str) -> tuple[str, list]:
    """Open an UPDATE change set, wait for CREATE_COMPLETE, return its id and resource changes."""
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-xsvc-apupd-"),
        ChangeSetType="UPDATE", TemplateBody=body,
    )["Id"]
    deadline = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"update change set still {cs['Status']!r} after 300 s")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"update change set ended {cs['Status']!r}"
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    return cs_id, changes


def _summary(changes: list) -> list:
    return [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]


def _apply(cfn, stack_id: str, cs_id: str) -> None:
    cfn.execute_change_set(ChangeSetName=cs_id)
    cfn.get_waiter("stack_update_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _stage_tag(s3c, account: str, arn: str):
    found = s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in found}.get("stage")


def _gone(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a not-found error, the call returned {result!r}")


def _drop_key(s3, bucket: str):
    def undo() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=_KEY)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return undo


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing only an access point's Tags updates it in place, while adding the create-only
    BucketAccountId replaces it: a new access point serves the bucket and the old one is deleted.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = ctx.unique_name("sim2real-xsvc-aprep-")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-aprep-"),
        TemplateBody=_template(bucket, "one", pin_owner=False),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _tear_down(cfn, stack_id))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    first = _outputs(cfn, stack_id)["EntryName"]
    first_arn = s3c.get_access_point(AccountId=ctx.account, Name=first)["AccessPointArn"]

    cs_id, changes = _preview(ctx, cfn, stack_id, _template(bucket, "two", pin_owner=False))
    assert _summary(changes) == [("Entry", "Modify", "False")], (
        f"a Tags-only change must modify in place, change set says {_summary(changes)!r}"
    )
    _apply(cfn, stack_id, cs_id)
    assert _outputs(cfn, stack_id)["EntryName"] == first, "a Tags change renamed the access point"
    stage = _stage_tag(s3c, ctx.account, first_arn)
    assert stage == "two", f"stage tag on the kept access point: expected 'two', got {stage!r}"

    cs_id, changes = _preview(ctx, cfn, stack_id, _template(bucket, "two", pin_owner=True))
    assert _summary(changes) == [("Entry", "Modify", "True")], (
        f"adding BucketAccountId must replace the access point, change set says {_summary(changes)!r}"
    )
    recreate = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                for d in changes[0]["Details"]]
    assert ("BucketAccountId", "Always") in recreate, f"change details were {recreate!r}"
    _apply(cfn, stack_id, cs_id)

    after = _outputs(cfn, stack_id)
    second = after["EntryName"]
    assert second != first, "a replaced access point must carry a new generated name"
    fresh = s3c.get_access_point(AccountId=ctx.account, Name=second)
    assert (fresh["Bucket"], fresh["BucketAccountId"]) == (bucket, ctx.account), (
        f"replacement fronts {fresh['Bucket']!r} owned by a 12-digit id: "
        f"{fresh['BucketAccountId'] == ctx.account}"
    )
    assert after["EntryAlias"] == fresh["Alias"], "the stack output Alias must name the replacement"
    err = _gone(lambda: s3c.get_access_point(AccountId=ctx.account, Name=first))
    want = ("NoSuchAccessPoint", "The specified accesspoint does not exist")
    assert err == want, f"the replaced access point: expected {want!r}, got {err!r}"

    s3.put_object(Bucket=fresh["Alias"], Key=_KEY, Body=b"served by the replacement")
    ctx.on_cleanup(_drop_key(s3, bucket))
    got = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert got == b"served by the replacement", f"bucket read back {got!r}"
    s3.delete_object(Bucket=bucket, Key=_KEY)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
