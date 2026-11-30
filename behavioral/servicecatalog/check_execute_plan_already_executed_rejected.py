"""execute-plan-already-executed-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-plan-already-executed-rejected"
GROUP = "provisioned-product-plans"
SERVICES = ["servicecatalog"]

_STACK_BODY = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"Where": {"Value": {"Ref": "AWS::Region"}}},
}
_TAG = [{"Key": "sim2real", "Value": CHECK}]

# A new session can be refused as unknown, then as denied, until IAM propagation finishes.
_WARMING = ("UnrecognizedClientException", "AccessDeniedException")


def _swallow_not_found(undo, *codes):
    """Run undo(); only the listed not-found codes count as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _rejection(fn):
    """(code, message) fn is refused with; raises if fn is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _wait(read, until, budget_s, what):
    deadline = time.time() + budget_s
    while True:
        value = read()
        if until(value):
            return value
        assert time.time() < deadline, f"{what} not settled within {budget_s}s: {value!r}"
        time.sleep(2)


def _id(value, prefix):
    """value, once it has the catalog id shape: a type prefix, a dash, 13 base-32 characters."""
    ok = isinstance(value, str) and re.fullmatch(prefix + r"-[a-z2-7]{13}", value)
    assert ok, (f"expected an id matching {prefix}-[a-z2-7]{{13}}, got a {type(value).__name__} "
                f"of length {len(value) if isinstance(value, str) else 0}")
    return value


def _requester(ctx):
    """A role the check owns that may use the catalog; returns (its catalog client, its ARN)."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-sc-planner-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_swallow_not_found(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="planner", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow_not_found(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="planner"), "NoSuchEntity"))
    for attempt in range(10):  # IAM propagation: the role is assumable only after a delay
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="planner")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # and its inline policy reaches the session after a delay
        try:
            sc.list_portfolios()
            return sc, arn
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _catalog(ctx, sc, who):
    """Bucket-hosted template, product, portfolio and both associations; returns
    (product id, artifact id, launch path id)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sc-plan-src-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def drop():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_swallow_not_found(drop, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="body.json", Body=json.dumps(_STACK_BODY).encode())
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/body.json", bucket, "body.json")

    made = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-beacon-"), Owner="sim2real", Tags=_TAG,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_swallow_not_found(lambda: sc.delete_product(Id=product),
                                      "ResourceNotFoundException"))
    _id(product, "prod")
    artifact = _id(made["ProvisioningArtifactDetail"]["Id"], "pa")
    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-plans-"), ProviderName="sim2real", Tags=_TAG,
        IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_swallow_not_found(lambda: sc.delete_portfolio(Id=portfolio),
                                      "ResourceNotFoundException"))
    _id(portfolio, "port")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_swallow_not_found(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=who,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_swallow_not_found(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=who), "ResourceNotFoundException"))

    def paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    path = _id(_wait(paths, bool, 120, "the launch paths")[0]["Id"], "lpv[0-9]")
    return product, artifact, path


def _provision_records(sc, pp_id):
    """The PROVISION_PRODUCT record ids in the provisioned product's history."""
    ids, token = [], None
    while True:
        kw = {"AccessLevelFilter": {"Key": "Account", "Value": "self"},
              "SearchFilter": {"Key": "provisionedproduct", "Value": pp_id}}
        if token:
            kw["PageToken"] = token
        page = sc.list_record_history(**kw)
        ids += [r["RecordId"] for r in page.get("RecordDetails", [])
                if r["RecordType"] == "PROVISION_PRODUCT"]
        token = page.get("NextPageToken")
        if not token:
            return ids


def _execute(sc, plan_id):
    """ExecuteProvisionedProductPlan, re-sent while the plan still reads as being created
    (its CREATE_SUCCESS can reach the describe before the executor); returns the RecordDetail."""
    pending = "Cannot execute ProvisionProduct Plan. Plan is in Invalid State CREATE_IN_PROGRESS"
    for attempt in range(6):
        try:
            return sc.execute_provisioned_product_plan(
                PlanId=plan_id, IdempotencyToken=uuid.uuid4().hex)["RecordDetail"]
        except ClientError as exc:
            if exc.response["Error"]["Message"] != pending or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 8))


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c4")
def run(ctx) -> None:
    """A provisioned-product plan executes once: after it reaches EXECUTE_SUCCESS a second
    ExecuteProvisionedProductPlan is refused with InvalidParametersException naming that state,
    and the provisioned product and its record history are left as they were."""
    sc, who = _requester(ctx)
    product, artifact, path = _catalog(ctx, sc, who)

    plan = sc.create_provisioned_product_plan(
        PlanName=ctx.unique_name("sim2real-sc-once-"), PlanType="CLOUDFORMATION",
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_TAG,
        ProvisionedProductName=ctx.unique_name("sim2real-sc-once-pp-"),
        IdempotencyToken=uuid.uuid4().hex)
    plan_id, pp = plan["PlanId"], plan["ProvisionProductId"]
    ctx.on_cleanup(_swallow_not_found(
        lambda: sc.delete_provisioned_product_plan(PlanId=plan_id, IgnoreErrors=True),
        "ResourceNotFoundException"))

    def terminate():
        _wait(lambda: sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]["Status"],
              lambda s: s != "UNDER_CHANGE", 50, "the provisioned product before terminating")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp, IgnoreErrors=True,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.time() + 50
        while True:
            try:
                sc.describe_provisioned_product(Id=pp)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            assert time.time() < deadline, f"provisioned product {pp!r} still present after 50s"
            time.sleep(2)
    ctx.on_cleanup(terminate)
    _id(plan_id, "plan")
    _id(pp, "pp")

    ready = _wait(lambda: sc.describe_provisioned_product_plan(PlanId=plan_id),
                  lambda d: d["ProvisionedProductPlanDetails"]["Status"] != "CREATE_IN_PROGRESS",
                  240, "the plan")["ProvisionedProductPlanDetails"]
    assert ready["Status"] == "CREATE_SUCCESS", (
        f"the plan settled at {ready['Status']!r} ({ready.get('StatusMessage')!r})")

    # Positive control: the first execution is accepted and provisions the product.
    first = _execute(sc, plan_id)
    _id(first["RecordId"], "rec")
    assert (first["RecordType"], first["ProvisionedProductId"] == pp) == (
        "PROVISION_PRODUCT", True), (
        f"the execution answered a {first['RecordType']!r} record for the plan's product="
        f"{first['ProvisionedProductId'] == pp}")
    live = _wait(lambda: sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"],
                 lambda d: d["Status"] not in ("UNDER_CHANGE", "PLAN_IN_PROGRESS"), 300,
                 "the executed plan's provisioned product")
    assert live["Status"] == "AVAILABLE", (
        f"the executed plan's product settled at {live['Status']!r} ({live.get('StatusMessage')!r})")
    done = _wait(lambda: sc.describe_provisioned_product_plan(PlanId=plan_id),
                 lambda d: d["ProvisionedProductPlanDetails"]["Status"] == "EXECUTE_SUCCESS",
                 120, "the executed plan")["ProvisionedProductPlanDetails"]
    assert done["ProvisionProductId"] == pp, "the executed plan names a different product"

    before = _wait(lambda: _provision_records(sc, pp), lambda ids: first["RecordId"] in ids, 60,
                   "the execution's record in the history")

    # The same plan, executed again with a fresh token, is refused for its state.
    code, message = _rejection(lambda: sc.execute_provisioned_product_plan(
        PlanId=plan_id, IdempotencyToken=uuid.uuid4().hex))
    expected = ("InvalidParametersException",
                "Cannot execute ProvisionProduct Plan. Plan is in Invalid State EXECUTE_SUCCESS")
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"

    after = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]
    assert (after["Status"], after["LastRecordId"]) == ("AVAILABLE", first["RecordId"]), (
        f"after the refusal the product is {after['Status']!r}; its last record is the first "
        f"execution's={after['LastRecordId'] == first['RecordId']}")
    records = _provision_records(sc, pp)
    assert sorted(records) == sorted(before), (
        f"the refusal changed the product's history from {len(before)} to {len(records)} "
        f"provisioning record(s)")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in
               sc.get_provisioned_product_outputs(ProvisionedProductId=pp)["Outputs"]}
    assert outputs.get("Where") == ctx.region, (
        f"the provisioned stack's Where output is {outputs.get('Where')!r}, expected {ctx.region!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
