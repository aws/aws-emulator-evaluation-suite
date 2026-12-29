"""update-provisioned-product-artifact-of-another-product-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-provisioned-product-artifact-of-another-product-rejected"
GROUP = "provisioned-products"
SERVICES = ["cloudformation", "servicecatalog"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_OPEN_RECORD = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")
_LAUNCH_WAIT_S = 420.0

# Two parameters echoed through outputs over one handle, so an update replaces nothing.
_PRODUCT = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Shade": {"Type": "String", "AllowedValues": ["amber", "teal"]},
                   "Label": {"Type": "String"}},
    "Resources": {"Pin": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"ShadeOut": {"Value": {"Ref": "Shade"}},
                "LabelOut": {"Value": {"Ref": "Label"}}},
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


def _budget(ctx, wanted: float) -> float:
    """``wanted`` seconds, capped by what the check's budget still leaves (never under 30 s)."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 90.0))


def _until(read, done, budget_s: float, what: str):
    """Read every 2 s until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _shaped(value, prefix: str, what: str) -> str:
    """``value`` once it has Service Catalog's id form: ``prefix`` and 13 lowercase alphanumerics."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[a-z0-9]{13}", value), (
        f"the {what} id is not a {prefix}- id: length {len(value) if isinstance(value, str) else 0}")
    return value


def _stack_shaped(ctx, value) -> str:
    """``value`` once it is a CloudFormation stack ARN in the check's own Region and account."""
    pattern = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
               r"[A-Za-z][A-Za-z0-9-]*/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the launch record's stack output is not a stack ARN of this account and Region: "
        f"length {len(value) if isinstance(value, str) else 0}")
    return value


# CreateProduct's answers while the new role's S3 read or CloudFormation grant propagates.
_NOT_YET = (r"Invalid templateBody\. Please make sure that your template is valid",
            r"User: \S+ is not authorized to perform: cloudformation:ValidateTemplate because no "
            r"identity-based policy allows the cloudformation:ValidateTemplate action.*")


def _until_readable(create, attempts: int = 10):
    """``create()`` once the new role's template read and validation have propagated; until then
    CreateProduct answers InvalidParametersException with one of the messages above."""
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParametersException" or attempt == attempts - 1 \
                    or not any(re.fullmatch(m, err["Message"], re.S) for m in _NOT_YET):
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateProduct never ran")


def _launcher(ctx):
    """A role of the check's own that may build and launch products; its client and ARN."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-scmix-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]})
    iam.put_role_policy(RoleName=role, PolicyName="launch", PolicyDocument=grant)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="launch"),
                             "NoSuchEntity"))
    for attempt in range(10):  # a new role becomes assumable once IAM has propagated it
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="mixer")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # the inline policy reaches the session on its own clock
        try:
            sc.list_portfolios()
            return sc, arn
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the launcher role never became usable")


def _template_url(ctx) -> str:
    """The product template in a bucket of the check's own; the object URL a product loads."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-scmix-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def drop_bucket():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="pin.json", Body=json.dumps(_PRODUCT).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/pin.json",
                             bucket, "pin.json")


def _gone(sc, pp_id: str) -> bool:
    """True once DescribeProvisionedProduct answers not-found for ``pp_id``."""
    try:
        sc.describe_provisioned_product(Id=pp_id)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _terminator(ctx, sc, pp_id: str):
    """A cleanup terminating the provisioned product unless it is already gone, then waiting."""

    def terminate() -> None:
        if _gone(sc, pp_id):
            return
        _until(lambda: sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
               ["Status"], lambda s: s != "UNDER_CHANGE", _budget(ctx, _LAUNCH_WAIT_S),
               "the provisioned product before its termination")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp_id,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(lambda: _gone(sc, pp_id), bool, _budget(ctx, _LAUNCH_WAIT_S),
               "the provisioned product's termination")

    return terminate


def _history(sc, pp_id: str) -> dict:
    """Every record ListRecordHistory lists for the provisioned product, id to record type."""
    return {r["RecordId"]: r["RecordType"]
            for page in sc.get_paginator("list_record_history").paginate(
                SearchFilter={"Key": "provisionedproduct", "Value": pp_id})
            for r in page["RecordDetails"]}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProvisionedProduct naming its own product with another product's provisioning artifact is
    refused with ResourceNotFoundException and leaves the launched stack and the provisioned
    product's last record as they were; the same update with the product's own artifact applies.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_UpdateProvisionedProduct.html
    """
    sc, launcher = _launcher(ctx)
    cfn = ctx.client("cloudformation")
    url = _template_url(ctx)

    def product_from(url_):
        made = _until_readable(lambda: sc.create_product(
            Name=ctx.unique_name("sim2real-xsvc-scmix-prod-"), Owner="sim2real", Tags=_LABEL,
            ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
            ProvisioningArtifactParameters={"Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE",
                                            "Info": {"LoadTemplateFromURL": url_}}))
        pid = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
        ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=pid), "ResourceNotFoundException"))
        return (_shaped(pid, "prod", "product"),
                _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa", "provisioning artifact"))

    product, artifact = product_from(url)
    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scmix-pf-"), ProviderName="sim2real",
        Tags=_LABEL, IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port", "portfolio")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=launcher,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=launcher), "ResourceNotFoundException"))

    def paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    path = _until(paths, bool, _budget(ctx, 120.0), "the product's launch path")[0]["Id"]
    _shaped(path, r"lpv\d+", "launch path")

    label = ctx.unique_name("label-")
    launch = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_LABEL,
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-scmix-pp-"),
        ProvisioningParameters=[{"Key": "Shade", "Value": "amber"},
                                {"Key": "Label", "Value": label}],
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp = launch["ProvisionedProductId"]
    ctx.on_cleanup(_terminator(ctx, sc, pp))
    _shaped(pp, "pp", "provisioned product")
    _shaped(launch["RecordId"], "rec", "launch record")
    settled = _until(lambda: sc.describe_record(Id=launch["RecordId"]),
                     lambda r: r["RecordDetail"]["Status"] not in _OPEN_RECORD,
                     _budget(ctx, _LAUNCH_WAIT_S), "the launch record")
    assert settled["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the launch ended {settled['RecordDetail']['Status']!r}: "
        f"{settled['RecordDetail'].get('RecordErrors')!r}")
    stack = {o["OutputKey"]: o.get("OutputValue")
             for o in settled.get("RecordOutputs", [])}.get("CloudformationStackARN")
    _stack_shaped(ctx, stack)

    other, foreign = product_from(url)
    assert other != product and foreign != artifact, (
        f"the second product shares the first one's ids: product {other == product!r}, "
        f"artifact {foreign == artifact!r}")
    update = {"ProvisioningParameters": [{"Key": "Shade", "Value": "teal"},
                                         {"Key": "Label", "UsePreviousValue": True}]}

    # The one break: an artifact id that belongs to a different product.
    got = _refusal(lambda: sc.update_provisioned_product(
        ProvisionedProductId=pp, ProductId=product, ProvisioningArtifactId=foreign,
        UpdateToken=uuid.uuid4().hex, **update))
    want = ("ResourceNotFoundException", f"ProvisioningArtifact not found for id: {foreign}")
    assert got == want, f"updating to another product's artifact answered {got!r}, want {want!r}"

    # Nothing moved: the provisioned product, its record history and the stack are unchanged.
    detail = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]
    assert (detail["Status"], detail["LastRecordId"], detail["ProvisioningArtifactId"]) == (
        "AVAILABLE", launch["RecordId"], artifact), (
        f"after the refusal the provisioned product is {detail['Status']!r}, last record and "
        f"artifact unchanged: {(detail['LastRecordId'] == launch['RecordId'], detail['ProvisioningArtifactId'] == artifact)!r}")
    history = _until(lambda: _history(sc, pp), lambda h: launch["RecordId"] in h,
                     _budget(ctx, 60.0), "the launch record in the record history")
    assert sorted(history.values()) == ["PROVISION_PRODUCT"], (
        f"after the refusal the record history holds {sorted(history.values())!r}")
    held = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    shade = {p["ParameterKey"]: p["ParameterValue"] for p in held["Parameters"]}.get("Shade")
    assert (held["StackStatus"], shade) == ("CREATE_COMPLETE", "amber"), (
        f"after the refusal the stack is {held['StackStatus']!r} with Shade {shade!r}")

    # Control: the identical update with the product's own artifact applies to the stack.
    changed = sc.update_provisioned_product(
        ProvisionedProductId=pp, ProductId=product, ProvisioningArtifactId=artifact,
        UpdateToken=uuid.uuid4().hex, **update)["RecordDetail"]
    _shaped(changed["RecordId"], "rec", "update record")
    closed = _until(lambda: sc.describe_record(Id=changed["RecordId"]),
                    lambda r: r["RecordDetail"]["Status"] not in _OPEN_RECORD,
                    _budget(ctx, _LAUNCH_WAIT_S), "the update record")
    assert closed["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the update ended {closed['RecordDetail']['Status']!r}: "
        f"{closed['RecordDetail'].get('RecordErrors')!r}")
    listed = _until(lambda: _history(sc, pp), lambda h: changed["RecordId"] in h,
                    _budget(ctx, 60.0), "the update record in the record history")
    assert (listed[launch["RecordId"]], listed[changed["RecordId"]]) == (
        "PROVISION_PRODUCT", "UPDATE_PROVISIONED_PRODUCT"), (
        f"after the control update the record history holds {sorted(listed.values())!r}")
    after = _until(lambda: cfn.describe_stacks(StackName=stack)["Stacks"][0],
                   lambda st: not st["StackStatus"].endswith("_IN_PROGRESS"),
                   _budget(ctx, 300.0), "the launched stack after the update")
    params = {p["ParameterKey"]: p["ParameterValue"] for p in after["Parameters"]}
    outs = {o["OutputKey"]: o["OutputValue"] for o in after.get("Outputs", [])}
    assert (after["StackStatus"], params.get("Shade"), outs.get("ShadeOut")) == (
        "UPDATE_COMPLETE", "teal", "teal"), (
        f"after the control update the stack is {after['StackStatus']!r} with Shade "
        f"{params.get('Shade')!r} and ShadeOut {outs.get('ShadeOut')!r}")
    assert (params.get("Label"), outs.get("LabelOut")) == (label, label), (
        f"the update kept the previous Label: parameter "
        f"{params.get('Label') == label!r}, output {outs.get('LabelOut') == label!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
