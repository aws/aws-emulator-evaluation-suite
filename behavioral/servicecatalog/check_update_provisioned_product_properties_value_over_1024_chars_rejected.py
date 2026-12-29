"""update-provisioned-product-properties-value-over-1024-chars-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-provisioned-product-properties-value-over-1024-chars-rejected"
GROUP = "value-bounds"
SERVICES = ["servicecatalog"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_STACK = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_SETTLED = ("AVAILABLE", "TAINTED", "ERROR")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code says gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _role(ctx, iam, stem: str, policy: dict | None) -> tuple:
    """A role trusted by this account, with an optional inline policy: (name, arn)."""
    name = ctx.unique_name(stem)[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="catalog-use",
                            PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
            RoleName=n, PolicyName="catalog-use"), "NoSuchEntity"))
    return name, arn


def _as_role(ctx, arn: str):
    """A Service Catalog client signed as ``arn``, retried while the new role propagates."""
    sts = ctx.client("sts")
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="catalog-user")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):
        try:
            sc.list_portfolios()
            return sc
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "AccessDenied") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return sc


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _template_url(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sc-src-").lower()[:63]
    kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="stack.json", Body=json.dumps(_STACK).encode())
    return ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/stack.json", bucket, "stack.json")


def _close(sc, pp_id: str, budget_s: float) -> None:
    """Terminate the provisioned product and wait until it no longer resolves."""
    try:
        sc.terminate_provisioned_product(ProvisionedProductId=pp_id,
                                         TerminateToken=uuid.uuid4().hex)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            sc.describe_provisioned_product(Id=pp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"provisioned product {pp_id!r} still resolves after termination")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _provisioned(ctx, sc, launcher_arn: str) -> str:
    """Provision a one-resource product as ``launcher_arn``; the id once it is AVAILABLE."""
    admin = ctx.client("servicecatalog")
    url = _template_url(ctx)
    made = admin.create_product(
        Name=ctx.unique_name("sim2real-sc-item-"), Owner="sim2real", Tags=_LABEL,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_product(Id=product),
                             "ResourceNotFoundException"))
    artifact = made["ProvisioningArtifactDetail"]["Id"]
    shelf = admin.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-shelf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex, Tags=_LABEL)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_portfolio(Id=shelf),
                             "ResourceNotFoundException"))
    admin.associate_product_with_portfolio(ProductId=product, PortfolioId=shelf)
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=shelf), "ResourceNotFoundException"))
    admin.associate_principal_with_portfolio(PortfolioId=shelf, PrincipalARN=launcher_arn,
                                             PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_principal_from_portfolio(
        PortfolioId=shelf, PrincipalARN=launcher_arn), "ResourceNotFoundException"))

    end = time.monotonic() + _budget(ctx, 120.0)
    path = None
    while path is None:
        try:
            found = sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            found = []
        if found:
            path = found[0]["Id"]
            break
        if time.monotonic() > end:
            raise AssertionError(f"product {product!r} gained no launch path for its principal")
        time.sleep(2)

    pp_id = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path,
        ProvisionedProductName=ctx.unique_name("sim2real-sc-pp-"),
        ProvisionToken=uuid.uuid4().hex, Tags=_LABEL)["RecordDetail"]["ProvisionedProductId"]
    ctx.on_cleanup(lambda: _close(sc, pp_id, 240.0))
    end = time.monotonic() + _budget(ctx, 300.0)
    while True:
        status = sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]["Status"]
        if status in _SETTLED:
            break
        if time.monotonic() > end:
            raise AssertionError(f"provisioned product {pp_id!r} still {status!r} at the deadline")
        time.sleep(2)
    assert status == "AVAILABLE", f"provisioning settled at {status!r}, expected 'AVAILABLE'"
    return pp_id


def _record_done(sc, record_id: str, budget_s: float) -> dict:
    """The record once it leaves CREATED and IN_PROGRESS."""
    end = time.monotonic() + budget_s
    while True:
        detail = sc.describe_record(Id=record_id)["RecordDetail"]
        if detail["Status"] in ("SUCCEEDED", "FAILED", "IN_PROGRESS_IN_ERROR"):
            return detail
        if time.monotonic() > end:
            raise AssertionError(f"record {record_id!r} still {detail['Status']!r} at the deadline")
        time.sleep(2)


def _owner(sc, pp_id: str) -> str:
    """The userArn Service Catalog holds as the provisioned product's owner, once search finds it."""
    for attempt in range(10):
        rows = []
        token = None
        while True:
            kw = {"AccessLevelFilter": {"Key": "Account", "Value": "self"},
                  "Filters": {"SearchQuery": [f"id:{pp_id}"]}}
            if token:
                kw["PageToken"] = token
            page = sc.search_provisioned_products(**kw)
            rows += [r for r in page.get("ProvisionedProducts", []) if r.get("Id") == pp_id]
            token = page.get("NextPageToken")
            if not token:
                break
        if rows:
            break
        time.sleep(min(2 * 1.5 ** attempt, 10))
    assert len(rows) == 1, f"search for {pp_id!r} returned {len(rows)} matching rows"
    return rows[0].get("UserArn", "")


def _property_records(sc, pp_id: str) -> list:
    """Every record id of type UPDATE_PROVISIONED_PRODUCT_PROPERTIES for ``pp_id``."""
    out = []
    token = None
    while True:
        kw = {"AccessLevelFilter": {"Key": "Account", "Value": "self"},
              "SearchFilter": {"Key": "provisionedproduct", "Value": pp_id}}
        if token:
            kw["PageToken"] = token
        page = sc.list_record_history(**kw)
        out += [r["RecordId"] for r in page.get("RecordDetails", [])
                if r["RecordType"] == "UPDATE_PROVISIONED_PRODUCT_PROPERTIES"]
        token = page.get("NextPageToken")
        if not token:
            return out


def _use(account: str) -> dict:
    """The provisioning role's inline policy; it reads only this check's own roles."""
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["servicecatalog:*", "cloudformation:*"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:GetRole",
         "Resource": f"arn:aws:iam::{account}:role/sim2real-sc-*"}]}


def _owner_settles(ctx, sc, pp_id: str, want: str) -> str:
    end = time.monotonic() + _budget(ctx, 60.0)
    while True:
        owner = _owner(sc, pp_id)
        if owner == want or time.monotonic() > end:
            return owner
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ProvisionedProductProperties value of 1025 characters fails length validation; 1024 and 0
    characters pass it and meet the ARN rules (InvalidParametersException), and the owner holds.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_UpdateProvisionedProductProperties.html
    """
    iam = ctx.client("iam")
    _, launcher = _role(ctx, iam, "sim2real-sc-launch-", _use(ctx.account))
    heir_name, heir = _role(ctx, iam, "sim2real-sc-heir-", None)
    sc = _as_role(ctx, launcher)
    pp_id = _provisioned(ctx, sc, launcher)
    before = _owner(sc, pp_id)

    def update(value: str):
        return sc.update_provisioned_product_properties(
            ProvisionedProductId=pp_id, ProvisionedProductProperties={"OWNER": value},
            IdempotencyToken=uuid.uuid4().hex)

    over = heir + "x" * (1025 - len(heir))
    assert len(over) == 1025, f"the over-long value is {len(over)} characters"
    assert _refusal(lambda: update(over)) == (
        "ValidationException",
        f"1 validation error detected: Value '{{OWNER={over}}}' at "
        "'provisionedProductProperties' failed to satisfy constraint: Map value must satisfy "
        "constraint: [Member must have length less than or equal to 1024, Member must have "
        "length greater than or equal to 0]"), "a 1025-character value was not refused as too long"

    at_limit = heir + "x" * (1024 - len(heir))
    longest = _refusal(lambda: update(at_limit))
    assert longest == (
        "InvalidParametersException",
        "1 validation error detected: Value at 'roleName' failed to satisfy constraint: Member "
        "must have length less than or equal to 64"), (
        f"a 1024-character value answered {longest!r}, expected the role-name refusal")
    empty = _refusal(lambda: update(""))
    assert empty == ("InvalidParametersException", "Arn syntax is invalid: "), (
        f"an empty value answered {empty!r}, expected the ARN syntax refusal")
    assert _property_records(sc, pp_id) == [], "a refused update still opened a property record"
    assert _owner(sc, pp_id) == before, "a refused update still changed the owner"

    accepted = update(heir)
    done = _record_done(sc, accepted["RecordId"], _budget(ctx, 120.0))
    assert done["Status"] == "SUCCEEDED", (
        f"the {len(heir)}-character owner value settled at {done['Status']!r}")
    owner = _owner_settles(ctx, sc, pp_id, heir)
    assert owner == heir, f"the owner reads {owner!r}, expected role {heir_name!r}"
    _close(sc, pp_id, _budget(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
