"""render-ui-template-role-arn-naming-no-role-rejected."""
from __future__ import annotations

import html
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'render-ui-template-role-arn-naming-no-role-rejected'
GROUP = 'template-preview'
SERVICES = ['iam', 'sagemaker']

_TEMPLATE = (
    '<crowd-form><blockquote>{{ task.input.quote }}</blockquote>'
    '<img src="{{ task.input.image | grant_read_access }}"/></crowd-form>'
)
_SAGEMAKER_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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


def _own_object(ctx, s3, prefix: str) -> str:
    """An object in the check's own bucket, as the s3:// URI the template signs."""
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="page/scan.png", Body=b"scan")
    return f"s3://{bucket}/page/scan.png"


def _not_found(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _preview(sm, role_arn: str, quote: str, image: str) -> dict:
    return sm.render_ui_template(
        UiTemplate={"Content": _TEMPLATE},
        Task={"Input": json.dumps({"quote": quote, "image": image})},
        RoleArn=role_arn,
    )


def _preview_once_assumable(sm, role_arn: str, quote: str, image: str) -> dict:
    """Preview until a just-created role's trust is in effect."""
    for attempt in range(10):
        out = _preview(sm, role_arn, quote, image)
        if out["Errors"] == [] or attempt == 9:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")



def _image_src(rendered: str) -> str:
    found = re.search(r'<img src="([^"]*)"', rendered)
    assert found, f"no image in the rendered content: {rendered[:300]!r}"
    return html.unescape(found.group(1))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template that signs an S3 URI reports MisconfiguredRole and signs no URL for a role ARN
    of this account naming no role, and renders once a role SageMaker may assume takes that name.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_RenderUiTemplate.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    image = _own_object(ctx, s3, "sim2real-xsvc-rutimg-")
    present = ctx.unique_name("sim2real-xsvc-rutp-")
    absent = ctx.unique_name("sim2real-xsvc-ruta-")
    quote = f"quote-{secrets.token_hex(4)}"

    present_arn = iam.create_role(
        RoleName=present, AssumeRolePolicyDocument=_SAGEMAKER_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=present), "NoSuchEntity"))
    absent_arn = present_arn.rsplit("/", 1)[0] + "/" + absent

    control = _preview_once_assumable(sm, present_arn, quote, image)
    assert control["Errors"] == [], f"the existing role's preview reported {control['Errors']!r}"
    assert f"<blockquote>{quote}</blockquote>" in control["RenderedContent"], (
        f"the existing role's preview did not render: {control['RenderedContent'][:300]!r}"
    )

    got = _not_found(lambda: iam.get_role(RoleName=absent))
    assert got == ("NoSuchEntity", f"The role with name {absent} cannot be found."), (
        f"reading the unnamed role gave {got!r}"
    )
    assert _image_src(control["RenderedContent"]).startswith("https://"), (
        f"the control preview did not sign the image: {control['RenderedContent'][:300]!r}"
    )

    refused = _preview(sm, absent_arn, quote, image)
    expected = [{
        "Code": "MisconfiguredRole",
        "Message": (
            f"The role ARN '{absent_arn}' is improperly configured. Make sure the role exists and "
            'that its trust relationship policy allows the action "sts:AssumeRole" for the '
            'service principal "sagemaker.amazonaws.com".'
        ),
    }]
    assert refused["Errors"] == expected, f"preview errors were {refused['Errors']!r}"
    src = _image_src(refused["RenderedContent"])
    assert src == f"about:blank#__invalidS3SetupError__{image}", (
        f"a refused preview signed the image as {src[:200]!r}, not the invalid-setup placeholder"
    )

    iam.create_role(
        RoleName=absent, AssumeRolePolicyDocument=_SAGEMAKER_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=absent), "NoSuchEntity"))
    restored = _preview_once_assumable(sm, absent_arn, quote, image)
    assert restored["Errors"] == [], (
        f"once the role exists the preview still reported {restored['Errors']!r}"
    )
    assert f"<blockquote>{quote}</blockquote>" in restored["RenderedContent"], (
        f"the restored preview did not render: {restored['RenderedContent'][:300]!r}"
    )
    assert _image_src(restored["RenderedContent"]).startswith("https://"), (
        f"the restored preview did not sign the image: {restored['RenderedContent'][:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
