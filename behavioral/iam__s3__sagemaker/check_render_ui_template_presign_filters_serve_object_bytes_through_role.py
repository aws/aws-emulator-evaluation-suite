"""render-ui-template-presign-filters-serve-object-bytes-through-role."""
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

CHECK = 'render-ui-template-presign-filters-serve-object-bytes-through-role'
GROUP = 'template-preview'
SERVICES = ['iam', 's3', 'sagemaker']

_TEMPLATE = (
    '<crowd-form><span id="grant">{{ task.input.uri | grant_read_access }}</span>'
    '<span id="presign">{{ task.input.uri | s3_presign }}</span>'
    '<p id="echo">{{ task.input.label }}</p></crowd-form>'
)

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=name)


def _create_role(ctx, iam, name: str) -> str:
    """A role SageMaker may assume; its delete is registered at once."""
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    return arn


def _allow(iam, name: str, action: str, resource: str) -> None:
    iam.put_role_policy(
        RoleName=name, PolicyName="preview-objects",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": action, "Resource": resource}]}),
    )


def _delete_role(iam, name: str) -> None:
    for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pname)
    iam.delete_role(RoleName=name)


def _render(sm, role_arn: str, task_input: dict) -> dict:
    """RenderUiTemplate, retried while a just-created role's trust is not yet in effect."""
    for attempt in range(10):
        out = sm.render_ui_template(
            UiTemplate={"Content": _TEMPLATE},
            Task={"Input": json.dumps(task_input)},
            RoleArn=role_arn,
        )
        if not any(e["Code"] == "MisconfiguredRole" for e in out["Errors"]) or attempt == 9:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _span(rendered: str, ident: str) -> str:
    found = re.search(rf'<span id="{ident}">(.*?)</span>', rendered, re.S)
    assert found, f"rendered content holds no span {ident!r}: {rendered[:300]!r}"
    return html.unescape(found.group(1).strip())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The grant_read_access and s3_presign filters turn an S3 URI into an HTTPS URL that S3 serves
    with the object's exact bytes, authorized by the role passed to RenderUiTemplate: the same
    template rendered with a role that may not read the object yields URLs S3 refuses.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/a2i-custom-templates.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    bucket = ctx.unique_name("sim2real-xsvc-rut-").lower()
    role = ctx.unique_name("sim2real-xsvc-rut-")
    twin = ctx.unique_name("sim2real-xsvc-rutn-")
    key = "previews/sample.bin"
    payload = secrets.token_bytes(48)
    label = f"label-{secrets.token_hex(4)}"

    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=payload)

    role_arn = _create_role(ctx, iam, role)
    twin_arn = _create_role(ctx, iam, twin)
    partition = role_arn.split(":")[1]
    _allow(iam, role, "s3:GetObject", f"arn:{partition}:s3:::{bucket}/*")
    # The twin may list the bucket, the neighbour of reading its objects, and nothing more.
    _allow(iam, twin, "s3:ListBucket", f"arn:{partition}:s3:::{bucket}")

    task_input = {"uri": f"s3://{bucket}/{key}", "label": label}
    fetched: dict = {}
    for attempt in range(10):
        out = _render(sm, role_arn, task_input)
        assert out["Errors"] == [], f"rendering reported errors: {out['Errors']!r}"
        urls = {f: _span(out["RenderedContent"], f) for f in ("grant", "presign")}
        fetched = {f: requests.get(ctx.endpoint_url(u), verify=ctx.http_verify, timeout=30)
                   for f, u in urls.items()}
        if all(r.status_code == 200 for r in fetched.values()) or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))  # the role's inline policy propagates to S3

    echo = re.search(r'<p id="echo">(.*?)</p>', out["RenderedContent"], re.S)
    assert echo and echo.group(1).strip() == label, (
        f"task.input.label rendered as {echo.group(1) if echo else None!r}, expected {label!r}"
    )
    for f, u in urls.items():
        assert u.startswith("https://"), f"the {f} filter produced {u[:80]!r}, not an HTTPS URL"
        assert bucket in u and key in u, f"the {f} URL does not name the object: {u[:200]!r}"
        r = fetched[f]
        assert r.status_code == 200, (
            f"S3 answered the {f} URL with {r.status_code}: {r.text[:300]!r}"
        )
        assert r.content == payload, (
            f"the {f} URL served {len(r.content)} bytes that differ from the "
            f"{len(payload)} bytes written"
        )

    denied_out = _render(sm, twin_arn, task_input)
    assert denied_out["Errors"] == [], (
        f"rendering with the twin role reported errors: {denied_out['Errors']!r}"
    )
    # SageMaker signs as a session of the passed role, so S3 names that session in its refusal.
    expected = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{twin}/TemplatePreview is not "
        f'authorized to perform: s3:GetObject on resource: "arn:{partition}:s3:::{bucket}/{key}"'
        " because no identity-based policy allows the s3:GetObject action",
    )
    for f in ("grant", "presign"):
        denied_url = _span(denied_out["RenderedContent"], f)
        resp = requests.get(ctx.endpoint_url(denied_url), verify=ctx.http_verify, timeout=30)
        assert resp.status_code == 403, (
            f"S3 answered the twin role's {f} URL with {resp.status_code}, expected 403"
        )
        body = ElementTree.fromstring(resp.content)
        got = (body.findtext("Code"), body.findtext("Message"))
        assert got == expected, (
            f"S3 refused the twin role's {f} URL with {got!r}, expected {expected!r}"
        )
        assert payload not in resp.content, f"the refused {f} response carried the object's bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
