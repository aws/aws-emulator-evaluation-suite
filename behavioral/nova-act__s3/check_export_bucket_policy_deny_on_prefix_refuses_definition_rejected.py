"""export-bucket-policy-deny-on-prefix-refuses-definition-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-bucket-policy-deny-on-prefix-refuses-definition-rejected"
GROUP = "cross-service"
SERVICES = ["nova-act", "s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _keys(s3, bucket: str) -> list:
    out, token = [], None
    while True:
        kw = {"Bucket": bucket}
        if token:
            kw["ContinuationToken"] = token
        page = s3.list_objects_v2(**kw)
        out.extend(o["Key"] for o in page.get("Contents", []))
        token = page.get("NextContinuationToken")
        if not token:
            return out


def _definition_names(nova, ctx) -> set:
    names, token = set(), None
    while (ctx.time_left() or 900.0) > 60:
        page = nova.list_workflow_definitions(**({"nextToken": token} if token else {}))
        names.update(d["workflowDefinitionName"] for d in page["workflowDefinitionSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    return names


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the policy, every object and then the bucket; a late write is deleted on retry."""
    s3.delete_bucket_policy(Bucket=bucket)
    for attempt in range(6):
        keys = _keys(s3, bucket)
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys[:1000]]})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 * (attempt + 1))


def _drop_definition(nova, name: str) -> None:
    """Delete the definition and wait until a read no longer finds it."""
    nova.delete_workflow_definition(workflowDefinitionName=name)
    for attempt in range(10):
        try:
            nova.get_workflow_definition(workflowDefinitionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"workflow definition {name!r} still readable after its delete")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket policy denying s3:PutObject under the export prefix makes CreateWorkflowDefinition
    refuse that exportConfig and create nothing; once the policy is removed the same call succeeds.

    Reference: https://docs.aws.amazon.com/nova-act/latest/userguide/security-iam-s3-export-permissions.html
    """
    s3 = ctx.client("s3")
    nova = ctx.client("nova-act", region="us-east-1")

    bucket = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name("sim2real-novadeny").lower())[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    prefix = f"blocked/{uuid.uuid4().hex[:10]}"
    open_prefix = f"open/{uuid.uuid4().hex[:10]}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyWritesUnderExportPrefix",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/{prefix}/*",
        }],
    }))

    # The deny is in force once this caller's own write under the prefix is refused.
    probe_code = None
    for attempt in range(10):
        try:
            s3.put_object(Bucket=bucket, Key=f"{prefix}/probe", Body=b"x")
        except ClientError as exc:
            probe_code = exc.response["Error"]["Code"]
            break
        s3.delete_object(Bucket=bucket, Key=f"{prefix}/probe")
        time.sleep(min(2 ** attempt, 15))
    assert probe_code == "AccessDenied", f"own PutObject under the denied prefix answered {probe_code!r}"

    # Control: the same bucket accepts an export prefix the policy does not cover.
    control = re.sub(r"[^a-zA-Z0-9_-]", "-", ctx.unique_name("sim2real-nvok"))[:40]
    nova.create_workflow_definition(
        name=control, clientToken=_token(),
        exportConfig={"s3BucketName": bucket, "s3KeyPrefix": open_prefix},
    )
    ctx.on_cleanup(_teardown(lambda n=control: _drop_definition(nova, n), "ResourceNotFoundException"))

    wf = re.sub(r"[^a-zA-Z0-9_-]", "-", ctx.unique_name("sim2real-nvdeny"))[:40]
    ctx.on_cleanup(_teardown(lambda n=wf: _drop_definition(nova, n), "ResourceNotFoundException"))
    got = _refusal(lambda: nova.create_workflow_definition(
        name=wf, clientToken=_token(),
        exportConfig={"s3BucketName": bucket, "s3KeyPrefix": prefix},
    ))
    expected = (
        "ValidationException",
        f"Failed to validate export bucket '{bucket}'. Ensure the bucket exists, is accessible, "
        f"and is owned by the calling account ({ctx.account}).",
    )
    assert got == expected, f"refused export prefix answered {got!r}, expected {expected!r}"

    names = _definition_names(nova, ctx)
    assert control in names, f"the control definition {control!r} is missing from the listing"
    assert wf not in names, f"the refused definition {wf!r} was created anyway"
    keys = _keys(s3, bucket)
    assert f"{open_prefix}/" in keys, f"no object at the accepted export prefix: {keys!r}"
    assert not [k for k in keys if k.startswith(f"{prefix}/")], (
        f"objects landed under the denied prefix: {keys!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    accepted = None
    for attempt in range(10):
        try:
            accepted = nova.create_workflow_definition(
                name=wf, clientToken=_token(),
                exportConfig={"s3BucketName": bucket, "s3KeyPrefix": prefix},
            )
            break
        except ClientError as exc:
            # A removed bucket policy can still be enforced for a short while.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    assert accepted["status"] == "ACTIVE", f"restored call answered status {accepted['status']!r}"
    keys = _keys(s3, bucket)
    assert f"{prefix}/" in keys, f"no object at the export prefix once the deny was removed: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
