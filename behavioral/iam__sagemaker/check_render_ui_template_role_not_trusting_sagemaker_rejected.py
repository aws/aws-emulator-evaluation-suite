"""render-ui-template-role-not-trusting-sagemaker-rejected."""
from __future__ import annotations

import html
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'render-ui-template-role-not-trusting-sagemaker-rejected'
GROUP = 'template-preview'
SERVICES = ['iam', 'sagemaker']

_TEMPLATE = (
    '<crowd-form><h2 id="caption">{{ task.input.caption }}</h2>'
    '<img src="{{ task.input.image | grant_read_access }}"/></crowd-form>'
)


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


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, iam, name: str, service: str) -> str:
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _preview(sm, role_arn: str, caption: str, image: str) -> dict:
    return sm.render_ui_template(
        UiTemplate={"Content": _TEMPLATE},
        Task={"Input": json.dumps({"caption": caption, "image": image})},
        RoleArn=role_arn,
    )


def _preview_once_assumable(sm, role_arn: str, caption: str, image: str) -> dict:
    """Preview until a role whose trust names SageMaker is in effect, as trust propagates."""
    for attempt in range(10):
        out = _preview(sm, role_arn, caption, image)
        if out["Errors"] == [] or attempt == 9:
            return out
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _image_src(rendered: str) -> str:
    found = re.search(r'<img src="([^"]*)"', rendered)
    assert found, f"no image in the rendered content: {rendered[:300]!r}"
    return html.unescape(found.group(1))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template that signs an S3 URI reports MisconfiguredRole and signs no URL when the role's
    trust policy does not let sagemaker.amazonaws.com assume it, while a twin role it trusts signs.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/a2i-permissions-security.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    image = _own_object(ctx, s3, "sim2real-xsvc-rutimg-")
    trusted = ctx.unique_name("sim2real-xsvc-rutt-")
    other = ctx.unique_name("sim2real-xsvc-ruto-")
    caption = f"caption-{secrets.token_hex(4)}"
    trusted_arn = _role(ctx, iam, trusted, "sagemaker.amazonaws.com")
    # The legal neighbour of the trusted principal: another service's principal.
    other_arn = _role(ctx, iam, other, "lambda.amazonaws.com")

    control = _preview_once_assumable(sm, trusted_arn, caption, image)
    assert control["Errors"] == [], f"the trusted role's preview reported {control['Errors']!r}"
    assert f'<h2 id="caption">{caption}</h2>' in control["RenderedContent"], (
        f"the trusted role's preview did not render the caption: "
        f"{control['RenderedContent'][:300]!r}"
    )
    assert _image_src(control["RenderedContent"]).startswith("https://"), (
        f"the control preview did not sign the image: {control['RenderedContent'][:300]!r}"
    )

    refused = _preview(sm, other_arn, caption, image)
    expected = [{
        "Code": "MisconfiguredRole",
        "Message": (
            f"The role ARN '{other_arn}' is improperly configured. Make sure the role exists and "
            'that its trust relationship policy allows the action "sts:AssumeRole" for the '
            'service principal "sagemaker.amazonaws.com".'
        ),
    }]
    assert refused["Errors"] == expected, f"preview errors were {refused['Errors']!r}"
    src = _image_src(refused["RenderedContent"])
    assert src == f"about:blank#__invalidS3SetupError__{image}", (
        f"a refused preview signed the image as {src[:200]!r}, not the invalid-setup placeholder"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
