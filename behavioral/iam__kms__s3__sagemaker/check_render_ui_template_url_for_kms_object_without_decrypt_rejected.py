"""render-ui-template-url-for-kms-object-without-decrypt-rejected."""
from __future__ import annotations

import html
import json
import re
import secrets
import time
from xml.etree import ElementTree

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'render-ui-template-url-for-kms-object-without-decrypt-rejected'
GROUP = 'template-preview'
SERVICES = ['iam', 'kms', 's3', 'sagemaker']

_TEMPLATE = '<crowd-form><audio src="{{ task.input.clip | s3_presign }}"></audio></crowd-form>'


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


def _remove_bucket(s3, name: str) -> None:
    """Empty and delete the bucket, then wait until it is gone, before its key is retired."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=name)
    s3.get_waiter("bucket_not_exists").wait(Bucket=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _remove_role(iam, name: str) -> None:
    for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pname)
    iam.delete_role(RoleName=name)


def _preview_role(ctx, iam, name: str, actions: list, resources: list) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, name), "NoSuchEntity"))
    _allow(iam, name, actions, resources)
    return arn


def _allow(iam, role: str, actions: list, resources: list) -> None:
    iam.put_role_policy(
        RoleName=role, PolicyName="preview-media",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": a, "Resource": r}
                          for a, r in zip(actions, resources)],
        }),
    )


def _clip_url(sm, role_arn: str, uri: str) -> str:
    """The URL s3_presign renders, once the role is assumable by SageMaker."""
    for attempt in range(10):
        out = sm.render_ui_template(
            UiTemplate={"Content": _TEMPLATE}, Task={"Input": json.dumps({"clip": uri})},
            RoleArn=role_arn,
        )
        if not any(e["Code"] == "MisconfiguredRole" for e in out["Errors"]) or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 30))
    assert out["Errors"] == [], f"rendering reported errors: {out['Errors']!r}"
    found = re.search(r'<audio src="([^"]*)"', out["RenderedContent"])
    assert found, f"no audio source in the rendered content: {out['RenderedContent'][:300]!r}"
    return html.unescape(found.group(1))


def _served(ctx, sm, role_arn: str, uri: str) -> requests.Response:
    """GET freshly rendered URLs until S3 serves one, as granted permissions propagate."""
    for attempt in range(10):
        r = requests.get(ctx.endpoint_url(_clip_url(sm, role_arn, uri)),
                         verify=ctx.http_verify, timeout=30)
        if r.status_code == 200 or attempt == 9:
            return r
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """S3 refuses an s3_presign URL for an SSE-KMS object when the role passed to RenderUiTemplate
    may read the object but not decrypt with its key, and serves the bytes once kms:Decrypt is granted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/a2i-permissions-security.html
    """
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")

    key_arn = kms.create_key(
        Description="sim2real template preview media key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-xsvc-rutk-").lower()
    key = "clips/intro.wav"
    clip = secrets.token_bytes(64)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    put = s3.put_object(Bucket=bucket, Key=key, Body=clip, ServerSideEncryption="aws:kms",
                        SSEKMSKeyId=key_arn)
    assert put["SSEKMSKeyId"] == key_arn, (
        "the object was encrypted under a key other than the one requested"
    )
    uri = f"s3://{bucket}/{key}"
    partition = key_arn.split(":")[1]
    objects = f"arn:{partition}:s3:::{bucket}/*"

    decrypter = ctx.unique_name("sim2real-xsvc-rutkd-")
    reader = ctx.unique_name("sim2real-xsvc-rutkr-")
    decrypter_arn = _preview_role(ctx, iam, decrypter, ["s3:GetObject", "kms:Decrypt"],
                                  [objects, key_arn])
    # The legal neighbour of kms:Decrypt on the key: kms:DescribeKey on the same key.
    reader_arn = _preview_role(ctx, iam, reader, ["s3:GetObject", "kms:DescribeKey"],
                               [objects, key_arn])

    control = _served(ctx, sm, decrypter_arn, uri)
    assert control.status_code == 200 and control.content == clip, (
        f"the decrypting role's URL answered {control.status_code} "
        f"with {len(control.content)} bytes"
    )

    refused = requests.get(ctx.endpoint_url(_clip_url(sm, reader_arn, uri)),
                           verify=ctx.http_verify, timeout=30)
    assert refused.status_code == 403, (
        f"S3 answered the URL of a role without kms:Decrypt with {refused.status_code}"
    )
    err = ElementTree.fromstring(refused.content)
    got = (err.findtext("Code"), err.findtext("Message"))
    expected = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{reader}/TemplatePreview is not "
        "authorized to perform: kms:Decrypt on resource: "
        f"{key_arn} because no identity-based policy allows the kms:Decrypt action",
    )
    assert got == expected, f"S3 refused the URL with {got!r}, expected {expected!r}"
    assert clip not in refused.content, "the refused response carried the object's bytes"

    _allow(iam, reader, ["s3:GetObject", "kms:Decrypt"], [objects, key_arn])
    restored = _served(ctx, sm, reader_arn, uri)
    assert restored.status_code == 200, (
        f"after granting kms:Decrypt S3 still answered {restored.status_code}: "
        f"{restored.text[:300]!r}"
    )
    assert restored.content == clip, (
        f"the restored URL served {len(restored.content)} bytes that differ from the object"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
