"""user-level-policy-refuses-account-access-level-filter."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-level-policy-refuses-account-access-level-filter"
GROUP = "access-levels"
SERVICES = ["iam", "servicecatalog"]

_POLICY = "record-reader"
_SESSION = "record-reader"
_READS = ["servicecatalog:ListRecordHistory", "servicecatalog:ScanProvisionedProducts"]
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_OPEN_RECORD = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")
# What launching and ending one provisioned product needs, granted without an access level.
_LAUNCH = ["servicecatalog:ListLaunchPaths", "servicecatalog:ProvisionProduct",
           "servicecatalog:DescribeRecord", "servicecatalog:DescribeProvisionedProduct",
           "servicecatalog:TerminateProvisionedProduct", "servicecatalog:TagResource",
           "cloudformation:*", "s3:GetObject"]

# A product with one placeholder resource, so a launch builds nothing billed.
_PRODUCT = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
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


def _reader_policy(level: str, launches: bool) -> str:
    """Record and provisioned-product reads allowed only at the named access level, and when
    ``launches``, what a launch needs with no access-level condition."""
    statements = [{"Effect": "Allow", "Action": _READS, "Resource": "*",
                   "Condition": {"StringEquals": {f"servicecatalog:{level}": "self"}}}]
    if launches:
        statements.append({"Effect": "Allow", "Action": _LAUNCH, "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _shaped(value, prefix: str, what: str) -> str:
    """``value`` once it has Service Catalog's id form: ``prefix`` and 13 lowercase alphanumerics."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[a-z0-9]{13}", value), (
        f"the {what} id is not of its documented form: length "
        f"{len(value) if isinstance(value, str) else 0}")
    return value


def _denial(fn):
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, it returned {sorted(answer)!r}")


# Answers a new role or session gives until IAM has propagated it.
_WARMING = frozenset({"AccessDenied", "AccessDeniedException", "UnrecognizedClientException"})


def _until_allowed(fn, what: str, attempts: int = 10):
    """``fn()`` once IAM has propagated the role or policy it needs; a denial past the bound fails."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what} never ran")


def _reader(ctx, iam, sts, level: str, launches: bool = False):
    """A role of the check's own granted record reads at ``level``; a client as its session."""
    role = ctx.unique_name("sim2real-xsvc-sclevel-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_reader_policy(level, launches))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))
    creds = _until_allowed(lambda: sts.assume_role(
        RoleArn=arn, RoleSessionName=_SESSION)["Credentials"], "assuming the new role")
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    return sc, role, arn


def _records(sc, level: str):
    """ListRecordHistory at the access level ``level`` for the caller itself."""
    return sc.list_record_history(AccessLevelFilter={"Key": level, "Value": "self"})


def _records_of(sc, level: str, pp_id: str) -> list:
    """Ids of the records at ``level`` for the provisioned product ``pp_id``, across all pages."""
    found, token = [], None
    while True:
        page = sc.list_record_history(
            AccessLevelFilter={"Key": level, "Value": "self"},
            SearchFilter={"Key": "provisionedproduct", "Value": pp_id},
            **({"PageToken": token} if token else {}))
        found += [r["RecordId"] for r in page.get("RecordDetails", [])]
        token = page.get("NextPageToken")
        if not token:
            return found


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


def _budget(ctx, wanted: float) -> float:
    """``wanted`` seconds, capped by what the check's budget still leaves (never under 30 s)."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 90.0))


def _template_url(ctx) -> str:
    """The product template in a bucket of the check's own; the object URL a product loads."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-sclevel-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def empty_and_drop():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(empty_and_drop, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="marker.json", Body=json.dumps(_PRODUCT).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/marker.json",
                             bucket, "marker.json")


def _product(ctx, url: str):
    """A product and portfolio of the check's own built from ``url``; their ids."""
    admin = ctx.client("servicecatalog")
    for attempt in range(8):  # a just-written template object may not be readable yet
        try:
            made = admin.create_product(
                Name=ctx.unique_name("sim2real-xsvc-sclevel-prod-"), Owner="sim2real",
                Tags=_LABEL, ProductType="CLOUD_FORMATION_TEMPLATE",
                IdempotencyToken=uuid.uuid4().hex,
                ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                                "Info": {"LoadTemplateFromURL": url}})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != (
                    "InvalidParametersException",
                    "Invalid templateBody. Please make sure that your template is valid") \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_product(Id=product),
                             "ResourceNotFoundException"))
    _shaped(product, "prod", "product")
    artifact = _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa", "provisioning artifact")
    portfolio = admin.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-sclevel-pf-"), ProviderName="sim2real",
        Tags=_LABEL, IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port", "portfolio")
    admin.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    return admin, product, artifact, portfolio


def _gone(sc, pp_id: str) -> bool:
    """True once DescribeProvisionedProduct answers not-found for ``pp_id``."""
    try:
        sc.describe_provisioned_product(Id=pp_id)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _ender(ctx, sc, pp_id: str):
    """A cleanup terminating the provisioned product once it settles, then waiting it out."""

    def end() -> None:
        if _gone(sc, pp_id):
            return
        _until(lambda: sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
               ["Status"], lambda st: st != "UNDER_CHANGE", _budget(ctx, 300.0),
               "the provisioned product before it is terminated")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp_id,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(lambda: _gone(sc, pp_id), bool, _budget(ctx, 300.0),
               "the provisioned product's termination")

    return end


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed record reads only under servicecatalog:userLevel lists its own launch at the
    User level and gets AccessDeniedException at Role and Account; a twin under accountLevel sees
    that launch at the Account level but not at the Role level, which is its own role's records.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/security_iam_service-with-iam-id-based-policies-examples.html
    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_AccessLevelFilter.html
    """
    iam, sts = ctx.client("iam"), ctx.client("sts")
    narrow, role, role_arn = _reader(ctx, iam, sts, "userLevel", launches=True)
    wide, _, _ = _reader(ctx, iam, sts, "accountLevel")
    partition = role_arn.split(":")[1]
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of length {len(role_arn)} that is not the role's own")
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    scope = f"arn:{partition}:servicecatalog:{ctx.region}:{ctx.account}:*/*"

    # The narrow role launches a provisioned product of the check's own, opening one record.
    admin, product, artifact, portfolio = _product(ctx, _template_url(ctx))
    admin.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=role_arn,
                                             PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=role_arn), "ResourceNotFoundException"))

    def launch_paths():
        try:
            return narrow.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING | {"ResourceNotFoundException"}:
                raise
            return []
    path = _until(launch_paths, bool, _budget(ctx, 120.0), "the launch path")[0]["Id"]
    _shaped(path, r"lpv\d+", "launch path")
    opened = narrow.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_LABEL,
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-sclevel-pp-"),
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp, record = opened["ProvisionedProductId"], opened["RecordId"]
    ctx.on_cleanup(_ender(ctx, narrow, pp))
    _shaped(pp, "pp", "provisioned product")
    _shaped(record, "rec", "launch record")
    settled = _until(lambda: narrow.describe_record(Id=record)["RecordDetail"],
                     lambda r: r["Status"] not in _OPEN_RECORD, _budget(ctx, 300.0),
                     "the launch record")
    assert settled["Status"] == "SUCCEEDED", (
        f"the launch ended {settled['Status']!r}: {settled.get('RecordErrors')!r}")

    # Control: at the level the policy grants, the role lists its own launch record.
    own = _until(lambda: _until_allowed(lambda: _records_of(narrow, "User", pp),
                                        "the User-level read"),
                 bool, _budget(ctx, 90.0), "the launch record at the User level")
    assert own == [record], f"the User-level read lists {len(own)} records, want the launch only"

    # The one break: the Role and Account levels are wider than userLevel grants.
    want = ("AccessDeniedException",
            f"User: {session_arn} is not authorized to perform: "
            f"servicecatalog:ListRecordHistory on resource: {scope} because no identity-based "
            f"policy allows the servicecatalog:ListRecordHistory action")
    for level in ("Role", "Account"):
        got = _denial(lambda lv=level: _records(narrow, lv))
        assert got == want, f"the {level}-level read under userLevel answered {got!r}, want {want!r}"

    # Twin: under accountLevel the Account level holds the other role's launch record, while the
    # Role level, scoped to the twin's own role, holds none of it.
    full = _until(lambda: _until_allowed(lambda: _records_of(wide, "Account", pp),
                                         "the Account-level read"),
                  bool, _budget(ctx, 90.0), "the launch record at the Account level")
    assert full == [record], (
        f"the Account-level read lists {len(full)} records, want the other role's launch only")
    middle = _records_of(wide, "Role", pp)
    assert middle == [], (
        f"the Role-level read under accountLevel lists {len(middle)} records of another role")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
