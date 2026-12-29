"""scan-provisioned-products-unissued-page-token-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-provisioned-products-unissued-page-token-rejected"
GROUP = "provisioned-product-listing"
SERVICES = ["servicecatalog"]

_STACK_BODY = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Placeholder": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, fallback: float = 600.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _template_bucket(ctx) -> tuple:
    """A bucket of this check holding the product template; returns (bucket, template URL)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scan-tpl-").lower()[:63]
    kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="stack.json", Body=json.dumps(_STACK_BODY).encode())
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/stack.json", bucket, "stack.json")
    return bucket, url


def _end_user(ctx, bucket: str):
    """An IAM role of this check, assumed; returns (servicecatalog client, role ARN)."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-scan-enduser-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["servicecatalog:*", "cloudformation:*"], "Resource": "*"},
        # CloudFormation fetches the service's own copy of the template as this role.
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="enduser", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="enduser"), "NoSuchEntity"))
    creds = None
    for attempt in range(10):  # a new role is refused to AssumeRole until IAM propagates it
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="scan")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    reader = ctx.client("s3", creds=keys)
    for attempt in range(10):  # CloudFormation reads the template as this role: wait for the grant
        try:
            reader.get_object(Bucket=bucket, Key="stack.json")["Body"].read()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return ctx.client("servicecatalog", creds=keys), arn


def _launchable_product(ctx, admin, url: str, end_user_arn: str):
    """A product in a portfolio granted to ``end_user_arn``; returns (product id, artifact id)."""
    made = admin.create_product(
        Name=ctx.unique_name("sim2real-scan-prod-"), Owner="catalog-admin", ProductType="CLOUD_FORMATION_TEMPLATE",
        ProvisioningArtifactParameters={"Name": "one", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}},
        IdempotencyToken=uuid.uuid4().hex, Tags=_TAG)
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda p=product: admin.delete_product(Id=p),
                             "ResourceNotFoundException"))
    artifact = made["ProvisioningArtifactDetail"]["Id"]
    portfolio = admin.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-scan-pf-"), ProviderName="catalog-admin",
        IdempotencyToken=uuid.uuid4().hex, Tags=_TAG)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=portfolio: admin.delete_portfolio(Id=p),
                             "ResourceNotFoundException"))
    admin.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(
        lambda p=product, f=portfolio: admin.disassociate_product_from_portfolio(
            ProductId=p, PortfolioId=f), "ResourceNotFoundException"))
    admin.associate_principal_with_portfolio(
        PortfolioId=portfolio, PrincipalARN=end_user_arn, PrincipalType="IAM")
    ctx.on_cleanup(_teardown(
        lambda f=portfolio: admin.disassociate_principal_from_portfolio(
            PortfolioId=f, PrincipalARN=end_user_arn), "ResourceNotFoundException"))
    assert re.fullmatch(r"prod-[a-z0-9]+", product), f"product id {product!r} is not prod-<id>"
    assert re.fullmatch(r"pa-[a-z0-9]+", artifact), f"artifact id {artifact!r} is not pa-<id>"
    return product, artifact


def _launch_path(ctx, sc, product: str) -> str:
    """The end user's launch path, polled until the new grant and the end user's policy apply."""
    deadline = time.monotonic() + min(180.0, max(10.0, _left(ctx) - 300))
    while True:
        try:
            paths = sc.list_launch_paths(ProductId=product)["LaunchPathSummaries"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "AccessDeniedException"):
                raise
            paths = []
        if paths:
            path = paths[0]["Id"]
            assert re.fullmatch(r"lpv3-[a-z0-9]+", path), f"launch path id {path!r} is not lpv3-<id>"
            return path
        if time.monotonic() > deadline:
            raise AssertionError(f"no launch path for {product!r} reached the end user")
        time.sleep(2)


def _scan_all(sc) -> list:
    """Every entry ScanProvisionedProducts returns for the caller, following NextPageToken."""
    out, token = [], None
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        kw = {"PageSize": 20}
        if token:
            kw["PageToken"] = token
        page = sc.scan_provisioned_products(**kw)
        out.extend(page["ProvisionedProducts"])
        token = page.get("NextPageToken")
        if not token:
            return out
    raise AssertionError(f"the scan was still issuing page tokens after {len(out)} entries")


def _terminate_and_wait(ctx, sc, pp_ids: list) -> None:
    """Terminate each provisioned product, then wait until Describe reports it not found."""
    for pp in pp_ids:
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp, TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    deadline = time.monotonic() + min(300.0, max(30.0, _left(ctx) - 30))
    pending = list(pp_ids)
    while pending:
        still = []
        for pp in pending:
            try:
                sc.describe_provisioned_product(Id=pp)
                still.append(pp)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        pending = still
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} provisioned product(s) still present after terminate")
            time.sleep(2)


def _provision(ctx, sc, product: str, artifact: str, path: str, count: int) -> list:
    """Launch ``count`` provisioned products of one artifact; returns their ids."""
    made = []
    for _ in range(count):
        pp = sc.provision_product(
            ProductId=product, ProvisioningArtifactId=artifact, PathId=path,
            ProvisionedProductName=ctx.unique_name("sim2real-scan-pp-")[:128],
            ProvisionToken=uuid.uuid4().hex, Tags=_TAG)["RecordDetail"]["ProvisionedProductId"]
        ctx.on_cleanup(lambda p=pp: _terminate_and_wait(ctx, sc, [p]))
        assert re.fullmatch(r"pp-[a-z0-9]+", pp), f"provisioned product id {pp!r} is not pp-<id>"
        made.append(pp)
    return made


def _await_listed(ctx, sc, own: set) -> None:
    """Poll the scan until every product in ``own`` is listed as AVAILABLE."""
    deadline = time.monotonic() + min(300.0, max(30.0, _left(ctx) - 240))
    while True:
        status = {e["Id"]: e["Status"] for e in _scan_all(sc) if e["Id"] in own}
        if set(status) == own and set(status.values()) == {"AVAILABLE"}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the scan never listed all {len(own)} products AVAILABLE: {status!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _walk(ctx, sc, size: int) -> tuple:
    """Follow NextPageToken at ``size`` until a page has none; returns (ids in order, page sizes)."""
    ids, sizes, token = [], [], None
    deadline = time.monotonic() + min(120.0, max(20.0, _left(ctx) - 200))
    while True:
        kw = {"PageSize": size}
        if token:
            kw["PageToken"] = token
        page = sc.scan_provisioned_products(**kw)
        ids.extend(e["Id"] for e in page["ProvisionedProducts"])
        sizes.append(len(page["ProvisionedProducts"]))
        token = page.get("NextPageToken")
        if not token:
            return ids, sizes
        assert isinstance(token, str) and len(token) <= 2024, f"NextPageToken {token!r} is not a token"
        if time.monotonic() > deadline:
            raise AssertionError(f"paging at size {size} had not ended after {len(sizes)} pages")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ScanProvisionedProducts refuses a PageToken it never issued with ValidationException, while
    the token it issued for the same scan still returns the next of the caller's products.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_ScanProvisionedProducts.html
    """
    admin = ctx.client("servicecatalog")
    bucket, url = _template_bucket(ctx)
    sc, end_user_arn = _end_user(ctx, bucket)
    product, artifact = _launchable_product(ctx, admin, url, end_user_arn)
    path = _launch_path(ctx, sc, product)
    made = _provision(ctx, sc, product, artifact, path, 2)
    own = set(made)
    _await_listed(ctx, sc, own)

    first = sc.scan_provisioned_products(PageSize=1)
    issued = first.get("NextPageToken")
    assert isinstance(issued, str) and issued, f"a first page of 1 of 2 entries carried token {issued!r}"
    first_ids = [e["Id"] for e in first["ProvisionedProducts"]]
    assert len(first_ids) == 1 and first_ids[0] in own, f"the first page listed {first_ids!r}"

    forged = "forged" + uuid.uuid4().hex
    got = _refusal(lambda: sc.scan_provisioned_products(PageSize=1, PageToken=forged))
    assert got == ("ValidationException", f"{forged} is not a valid NextToken."), (
        f"a PageToken the scan never issued gave {got!r}")

    second = sc.scan_provisioned_products(PageSize=1, PageToken=issued)
    second_ids = [e["Id"] for e in second["ProvisionedProducts"]]
    assert second_ids == sorted(own - set(first_ids)), (
        f"the issued token's page listed {second_ids!r}, expected the other product "
        f"{sorted(own - set(first_ids))!r}")

    ids, _sizes = _walk(ctx, sc, 1)
    assert sorted(ids) == sorted(own), (
        f"after the refused token a full walk listed {sorted(ids)!r}, expected {sorted(own)!r}")

    _terminate_and_wait(ctx, sc, made)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
