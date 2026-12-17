"""render-ui-template-url-from-role-without-get-object-rejected."""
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

CHECK = 'render-ui-template-url-from-role-without-get-object-rejected'
GROUP = 'template-preview'
SERVICES = ['iam', 's3', 'sagemaker']

_TEMPLATE = '<crowd-form><img id="shot" src="{{ task.input.image | grant_read_access }}"/></crowd-form>'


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


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=name)


def _drop_role(iam, name: str) -> None:
    for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pname)
    iam.delete_role(RoleName=name)


def _new_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    return arn


def _grant(iam, role: str, action: str, resource: str) -> None:
    iam.put_role_policy(
        RoleName=role, PolicyName="preview-objects",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
        }),
    )


def _image_url(sm, role_arn: str, uri: str) -> str:
    """The URL grant_read_access renders, once the role is assumable by SageMaker."""
    for attempt in range(10):
        out = sm.render_ui_template(
            UiTemplate={"Content": _TEMPLATE}, Task={"Input": json.dumps({"image": uri})},
            RoleArn=role_arn,
        )
        if not any(e["Code"] == "MisconfiguredRole" for e in out["Errors"]) or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert out["Errors"] == [], f"rendering reported errors: {out['Errors']!r}"
    found = re.search(r'<img id="shot" src="([^"]*)"', out["RenderedContent"])
    assert found, f"no image source in the rendered content: {out['RenderedContent'][:300]!r}"
    return html.unescape(found.group(1))


def _fetch_until_served(ctx, sm, role_arn: str, uri: str) -> requests.Response:
    """GET a freshly rendered URL until S3 serves it, as a granted policy propagates."""
    for attempt in range(10):
        r = requests.get(ctx.endpoint_url(_image_url(sm, role_arn, uri)),
                         verify=ctx.http_verify, timeout=30)
        if r.status_code == 200 or attempt == 9:
            return r
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A grant_read_access URL is signed as the role passed to RenderUiTemplate, so S3 refuses it
    when that role may not read the object, and serves it once the role is granted s3:GetObject.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/a2i-permissions-security.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    bucket = ctx.unique_name("sim2real-xsvc-rutd-").lower()
    key = "frames/one.png"
    body = secrets.token_bytes(40)
    uri = f"s3://{bucket}/{key}"

    kwargs = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=body)

    reader = ctx.unique_name("sim2real-xsvc-rutr-")
    lacking = ctx.unique_name("sim2real-xsvc-rutl-")
    reader_arn = _new_role(ctx, iam, reader)
    lacking_arn = _new_role(ctx, iam, lacking)
    partition = reader_arn.split(":")[1]
    objects = f"arn:{partition}:s3:::{bucket}/*"
    _grant(iam, reader, "s3:GetObject", objects)
    # The legal neighbour of the missing permission: a read of the object's tags only.
    _grant(iam, lacking, "s3:GetObjectTagging", objects)

    control = _fetch_until_served(ctx, sm, reader_arn, uri)
    assert control.status_code == 200 and control.content == body, (
        f"the reader role's URL answered {control.status_code} with {len(control.content)} bytes"
    )

    refused = requests.get(ctx.endpoint_url(_image_url(sm, lacking_arn, uri)),
                           verify=ctx.http_verify, timeout=30)
    assert refused.status_code == 403, (
        f"S3 answered the URL of a role without s3:GetObject with {refused.status_code}"
    )
    err = ElementTree.fromstring(refused.content)
    got = (err.findtext("Code"), err.findtext("Message"))
    # SageMaker signs the URL from a session of the passed role named TemplatePreview.
    expected = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{lacking}/TemplatePreview is not "
        f'authorized to perform: s3:GetObject on resource: "{objects[:-1]}{key}" because no '
        "identity-based policy allows the s3:GetObject action",
    )
    assert got == expected, f"S3 refused the URL with {got!r}, expected {expected!r}"
    assert body not in refused.content, "the refused response carried the object's bytes"

    _grant(iam, lacking, "s3:GetObject", objects)
    restored = _fetch_until_served(ctx, sm, lacking_arn, uri)
    assert restored.status_code == 200, (
        f"after granting s3:GetObject S3 still answered {restored.status_code}: "
        f"{restored.text[:300]!r}"
    )
    assert restored.content == body, (
        f"the restored URL served {len(restored.content)} bytes that differ from the object"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
