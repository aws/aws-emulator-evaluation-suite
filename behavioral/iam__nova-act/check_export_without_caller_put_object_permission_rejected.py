"""export-without-caller-put-object-permission-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-without-caller-put-object-permission-rejected"
GROUP = "cross-service"
SERVICES = ["iam", "nova-act"]

_NOVA_ACTIONS = [
    "nova-act:CreateWorkflowDefinition",
    "nova-act:GetWorkflowDefinition",
    "nova-act:DeleteWorkflowDefinition",
    "nova-act:ListWorkflowDefinitions",
]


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


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object and then the bucket; a late write is deleted on the next pass."""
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


def _definition_names(nova, ctx) -> set:
    names, token = set(), None
    while (ctx.time_left() or 900.0) > 60:
        page = nova.list_workflow_definitions(**({"nextToken": token} if token else {}))
        names.update(d["workflowDefinitionName"] for d in page["workflowDefinitionSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    return names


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


def _make_role(ctx, iam, name: str, statements: list) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="caller",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="caller"), "NoSuchEntity"
    ))
    return arn


def _caller(ctx, sts, arn: str):
    """A Nova Act client signing as the assumed role; a new role is assumable once IAM propagates."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=arn, RoleSessionName="export-caller", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    k = c["Credentials"]
    return ctx.client("nova-act", region="us-east-1", creds={
        "aws_access_key_id": k["AccessKeyId"],
        "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Nova Act writes an export with the caller's own identity, not a service role: a caller
    lacking s3:PutObject is refused with ValidationException, one holding it is accepted.

    Reference: https://docs.aws.amazon.com/nova-act/latest/userguide/security-iam-service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    s3 = ctx.client("s3")
    admin = ctx.client("nova-act", region="us-east-1")

    bucket = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name("sim2real-novaiam").lower())[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    nova_stmt = {"Effect": "Allow", "Action": _NOVA_ACTIONS, "Resource": "*"}
    put_stmt = {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}
    writer_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-nvwriter")[:64], [nova_stmt, put_stmt])
    bare_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-nvbare")[:64], [nova_stmt])

    control_prefix = f"control/{uuid.uuid4().hex[:10]}"
    prefix = f"refused/{uuid.uuid4().hex[:10]}"
    control = re.sub(r"[^a-zA-Z0-9_-]", "-", ctx.unique_name("sim2real-nvctl"))[:40]
    wf = re.sub(r"[^a-zA-Z0-9_-]", "-", ctx.unique_name("sim2real-nvbare"))[:40]
    ctx.on_cleanup(_teardown(lambda n=control: _drop_definition(admin, n), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda n=wf: _drop_definition(admin, n), "ResourceNotFoundException"))

    writer = _caller(ctx, sts, writer_arn)
    bare = _caller(ctx, sts, bare_arn)

    # Control: a caller holding s3:PutObject on the bucket gets its export accepted.
    for attempt in range(10):
        try:
            writer.create_workflow_definition(
                name=control, clientToken=_token(),
                exportConfig={"s3BucketName": bucket, "s3KeyPrefix": control_prefix},
            )
            break
        except ClientError as exc:
            # A new role's grants reach each service after a propagation delay.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException") \
                    or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    assert f"{control_prefix}/" in _keys(s3, bucket), "the accepted export wrote nothing under its prefix"

    got = None
    for attempt in range(10):
        got = _refusal(lambda: bare.create_workflow_definition(
            name=wf, clientToken=_token(),
            exportConfig={"s3BucketName": bucket, "s3KeyPrefix": prefix},
        ))
        if got[0] != "AccessDeniedException":
            break
        time.sleep(min(2 ** attempt, 15))
    expected = (
        "ValidationException",
        f"Failed to validate export bucket '{bucket}'. Ensure the bucket exists, is accessible, "
        f"and is owned by the calling account ({ctx.account}).",
    )
    assert got == expected, f"caller without s3:PutObject answered {got!r}, expected {expected!r}"

    names = _definition_names(admin, ctx)
    assert control in names, f"the control definition {control!r} is missing from the listing"
    assert wf not in names, f"the refused definition {wf!r} was created anyway"
    keys = _keys(s3, bucket)
    assert not [k for k in keys if k.startswith(f"{prefix}/")], f"refused export wrote objects: {keys!r}"

    # The identical request from the caller that holds s3:PutObject is accepted.
    accepted = writer.create_workflow_definition(
        name=wf, clientToken=_token(),
        exportConfig={"s3BucketName": bucket, "s3KeyPrefix": prefix},
    )
    assert accepted["status"] == "ACTIVE", f"writer's identical request answered {accepted!r}"
    keys = _keys(s3, bucket)
    assert f"{prefix}/" in keys, f"no object at the export prefix after the writer's call: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
