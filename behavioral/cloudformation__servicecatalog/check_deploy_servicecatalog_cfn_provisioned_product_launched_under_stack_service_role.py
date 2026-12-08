"""deploy-servicecatalog-cfn-provisioned-product-launched-under-stack-service-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-servicecatalog-cfn-provisioned-product-launched-under-stack-service-role"
GROUP = "deploy"
SERVICES = ["cloudformation", "servicecatalog"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


# ---- Check-specific: the template, then run(). ----

def _sc_id(value, prefix, what):
    """``value`` once it has a Service Catalog id's shape: ``prefix-`` and 13 [a-z0-9]."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[a-z0-9]{{13}}", value), (
        f"{what} {value!r} is not a {prefix}- id")
    return value


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _launcher_policy(partition, region, account):
    """End-user rights for a stack service role that launches and terminates one product."""
    stacks = f"arn:{partition}:cloudformation:{region}:{account}"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["cloudformation:CreateStack", "cloudformation:DeleteStack",
                        "cloudformation:UpdateStack", "cloudformation:DescribeStackEvents",
                        "cloudformation:SetStackPolicy", "cloudformation:ValidateTemplate",
                        "cloudformation:TagResource", "cloudformation:UntagResource"],
             "Resource": [f"{stacks}:stack/SC-*"]},
            {"Effect": "Allow",
             "Action": ["cloudformation:DescribeStacks", "cloudformation:ListStacks",
                        "cloudformation:GetTemplateSummary",
                        "servicecatalog:DescribeProduct", "servicecatalog:DescribeProductView",
                        "servicecatalog:DescribeProvisioningParameters",
                        "servicecatalog:ListLaunchPaths", "servicecatalog:ProvisionProduct",
                        "servicecatalog:TagResource", "servicecatalog:UntagResource"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["servicecatalog:DescribeProvisionedProduct",
                        "servicecatalog:DescribeRecord", "servicecatalog:ListRecordHistory",
                        "servicecatalog:TerminateProvisionedProduct",
                        "servicecatalog:UpdateProvisionedProduct",
                        "servicecatalog:ScanProvisionedProducts",
                        "servicecatalog:SearchProvisionedProducts"],
             "Resource": "*"},
            # The launched stack's template is the object Service Catalog stored for the version.
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"StringEquals": {
                 "s3:ExistingObjectTag/servicecatalog:provisioning": "true"}}},
        ],
    })


def _make_launcher(ctx, iam, name, partition):
    """A role CloudFormation and this account may assume, holding only end-user rights."""
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
         "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]

    def _drop():
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="launch")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    iam.put_role_policy(RoleName=name, PolicyName="launch",
                        PolicyDocument=_launcher_policy(partition, ctx.region, ctx.account))
    return arn


def _as_launcher(ctx, role_arn, probe_stack_id):
    """CloudFormation and Service Catalog clients signed as the role, once IAM has propagated."""
    sts = ctx.client("sts")
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn,
                                RoleSessionName="sim2real-launcher")["Credentials"]
            creds = {"aws_access_key_id": c["AccessKeyId"],
                     "aws_secret_access_key": c["SecretAccessKey"],
                     "aws_session_token": c["SessionToken"]}
            cf = ctx.client("cloudformation", creds=creds)
            cf.describe_stacks(StackName=probe_stack_id)
            return cf, ctx.client("servicecatalog", creds=creds)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        # IAM exposes no propagation signal; the bounded AccessDenied retry is the wait.
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _source(motto_default):
    """The product's template: one parameter returned as an output, nothing outside the stack."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Greeting": {"Type": "String", "Default": motto_default}},
        "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"GreetingEcho": {"Value": {"Ref": "Greeting"}}},
    })


def _catalog(n, source_stack_id, role_arn):
    """Portfolio, product imported from the source stack, and the role's launch path."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Folio": {"Type": "AWS::ServiceCatalog::Portfolio", "Properties": {
                "DisplayName": n["folio"], "ProviderName": "sim2real-catalog-team"}},
            "Item": {"Type": "AWS::ServiceCatalog::CloudFormationProduct", "Properties": {
                "Name": n["item"], "Owner": "sim2real-catalog-team",
                "ProvisioningArtifactParameters": [{
                    "Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                    "Info": {"ImportFromPhysicalId": source_stack_id}}]}},
            "FolioItem": {"Type": "AWS::ServiceCatalog::PortfolioProductAssociation",
                          "Properties": {"PortfolioId": {"Ref": "Folio"},
                                         "ProductId": {"Ref": "Item"}}},
            "FolioLauncher": {"Type": "AWS::ServiceCatalog::PortfolioPrincipalAssociation",
                              "Properties": {"PortfolioId": {"Ref": "Folio"},
                                             "PrincipalType": "IAM",
                                             "PrincipalARN": role_arn}},
        },
        "Outputs": {
            "FolioId": {"Value": {"Ref": "Folio"}},
            "ItemId": {"Value": {"Ref": "Item"}},
            "ItemArtifact": {"Value": {"Fn::GetAtt": ["Item", "ProvisioningArtifactIds"]}},
        },
    })


def _launch(n, product_id, greeting):
    """The resource under test alone, so the stack's service role is the launching end user."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Unit": {
            "Type": "AWS::ServiceCatalog::CloudFormationProvisionedProduct",
            "Properties": {
                "ProductId": product_id,
                "ProvisioningArtifactName": "v1",
                "ProvisionedProductName": n["unit"],
                "ProvisioningParameters": [{"Key": "Greeting", "Value": greeting}],
                "Tags": [{"Key": "sim2real-unit", "Value": n["unit"]}],
            }}},
        "Outputs": {
            "UnitRef": {"Value": {"Ref": "Unit"}},
            "UnitId": {"Value": {"Fn::GetAtt": ["Unit", "ProvisionedProductId"]}},
            "UnitRecord": {"Value": {"Fn::GetAtt": ["Unit", "RecordId"]}},
            "UnitStack": {"Value": {"Fn::GetAtt": ["Unit", "CloudformationStackArn"]}},
            "UnitGreeting": {"Value": {"Fn::GetAtt": ["Unit", "Outputs.GreetingEcho"]}},
        },
    })


def _launch_paths(sc, product_id):
    """``(id, name)`` of each launch path DescribeProduct offers, else its error while it settles."""
    try:
        view = sc.describe_product(Id=product_id)
    except ClientError as exc:
        return exc.response["Error"]
    return sorted((p["Id"], p.get("Name")) for p in view.get("LaunchPaths", []))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack whose service role is the end user launches a Service Catalog product.

    The read handler's calls by physical id return the template's product, version, name,
    parameter and tag, and the same reads report the product gone after the stack is deleted.
    """
    cf = ctx.client("cloudformation")
    sc = ctx.client("servicecatalog")
    iam = ctx.client("iam")
    n = {k: ctx.unique_name(f"sim2real-scpp-{k}-")
         for k in ("role", "src", "cat", "run", "folio", "item", "unit")}
    greeting = f"hello-{n['unit'][-6:]}"

    source_id = create_stack(ctx, cf, n["src"], _source("unset"))
    partition = source_id.split(":")[1]
    role_arn = _make_launcher(ctx, iam, n["role"], partition)
    status = wait_stack(cf, source_id)
    assert status == "CREATE_COMPLETE", f"source stack ended {status!r}"

    catalog_id = create_stack(ctx, cf, n["cat"], _catalog(n, source_id, role_arn))
    status = wait_stack(cf, catalog_id)
    assert status == "CREATE_COMPLETE", f"catalog stack ended {status!r}"
    cat = stack_outputs(cf, catalog_id)
    product_id = _sc_id(cat["ItemId"], "prod", "Ref of the product")
    folio_id = _sc_id(cat["FolioId"], "port", "Ref of the portfolio")
    artifact_id = _sc_id(cat["ItemArtifact"], "pa", "GetAtt ProvisioningArtifactIds")

    # The end user's view of the product: its launch path is the portfolio the role was added to.
    _, role_sc = _as_launcher(ctx, role_arn, source_id)
    paths = until(lambda: _launch_paths(role_sc, product_id),
                  lambda p: isinstance(p, list) and [name for _, name in p] == [n["folio"]])
    assert len(paths) == 1, f"launch paths {paths!r}, expected the one portfolio"
    path_id = _sc_id(paths[0][0], "lpv3", "the launch path id")

    launch_id = create_stack(ctx, cf, n["run"], _launch(n, product_id, greeting),
                             RoleARN=role_arn)
    status = wait_stack(cf, launch_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"launch stack ended {status!r}: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in stack_events(cf, launch_id) if e['ResourceStatus'].endswith('FAILED')]!r}"
    )
    out = stack_outputs(cf, launch_id)
    physical = cf.describe_stack_resource(
        StackName=launch_id, LogicalResourceId="Unit")["StackResourceDetail"]["PhysicalResourceId"]
    _sc_id(physical, "pp", "the provisioned product's physical id")
    _sc_id(out["UnitRecord"], "rec", "GetAtt RecordId")
    assert (out["UnitRef"], out["UnitId"]) == (physical, physical), (
        f"Ref {out['UnitRef']!r} and GetAtt ProvisionedProductId {out['UnitId']!r} "
        f"differ from the physical id {physical!r}"
    )

    # Ref against an independent, paginated listing of the account's provisioned products.
    listed = until(
        lambda: [p["Id"] for p in paginate(
            sc, "scan_provisioned_products", "ProvisionedProducts",
            AccessLevelFilter={"Key": "Account", "Value": "self"}) if p["Name"] == n["unit"]],
        bool)
    assert listed == [physical], f"ScanProvisionedProducts lists {listed!r} under the unit name"

    # The read handler: DescribeProvisionedProduct and DescribeRecord by id, the product's own view.
    detail = role_sc.describe_provisioned_product(Id=physical)["ProvisionedProductDetail"]
    arn = f"arn:{partition}:servicecatalog:{ctx.region}:{ctx.account}:stack/{n['unit']}/{physical}"
    got = {k: detail.get(k) for k in ("Id", "Name", "Arn", "Type", "Status", "ProductId",
                                      "ProvisioningArtifactId", "LastRecordId")}
    want = {"Id": physical, "Name": n["unit"], "Arn": arn, "Type": "CFN_STACK",
            "Status": "AVAILABLE", "ProductId": product_id,
            "ProvisioningArtifactId": artifact_id, "LastRecordId": out["UnitRecord"]}
    assert got == want, f"DescribeProvisionedProduct {got!r}, expected {want!r}"

    record = role_sc.describe_record(Id=out["UnitRecord"])
    rd = record["RecordDetail"]
    got = {k: rd.get(k) for k in ("RecordId", "ProvisionedProductId", "ProvisionedProductName",
                                  "Status", "RecordType", "ProductId", "ProvisioningArtifactId",
                                  "PathId")}
    want = {"RecordId": out["UnitRecord"], "ProvisionedProductId": physical,
            "ProvisionedProductName": n["unit"], "Status": "SUCCEEDED",
            "RecordType": "PROVISION_PRODUCT", "ProductId": product_id,
            "ProvisioningArtifactId": artifact_id, "PathId": path_id}
    assert got == want, f"DescribeRecord {got!r}, expected {want!r}"
    record_tags = {t["Key"]: t["Value"] for t in rd.get("RecordTags", [])}
    # Service Catalog stamps who launched what from where; the launcher is the stack's role session.
    catalog = f"arn:{partition}:catalog:{ctx.region}:{ctx.account}"
    want_tags = {
        "sim2real-unit": n["unit"], "sim2real": n["run"],
        "aws:servicecatalog:productArn": f"{catalog}:product/{product_id}",
        "aws:servicecatalog:portfolioArn": f"{catalog}:portfolio/{folio_id}",
        "aws:servicecatalog:provisioningArtifactIdentifier": artifact_id,
        "aws:servicecatalog:provisionedProductArn": arn,
        "aws:servicecatalog:provisioningPrincipalArn":
            f"arn:{partition}:sts::{ctx.account}:assumed-role/{n['role']}/AWSCloudFormation",
    }
    assert record_tags == want_tags, f"record tags {record_tags!r}, expected {want_tags!r}"
    record_out = {o["OutputKey"]: o.get("OutputValue") for o in record.get("RecordOutputs", [])}
    assert record_out.get("GreetingEcho") == greeting, f"record outputs {record_out!r}"
    assert out["UnitGreeting"] == greeting, f"GetAtt Outputs.GreetingEcho {out['UnitGreeting']!r}"

    view = role_sc.describe_product(Id=product_id)
    got = (view["ProductViewSummary"].get("ProductId"), view["ProductViewSummary"].get("Name"),
           sorted(a["Id"] for a in view.get("ProvisioningArtifacts", [])))
    assert got == (product_id, n["item"], [artifact_id]), f"DescribeProduct {got!r}"

    # The stack Service Catalog launched carries the parameter the template passed.
    inner = cf.describe_stacks(StackName=out["UnitStack"])["Stacks"][0]
    params = {p["ParameterKey"]: p.get("ParameterValue") for p in inner.get("Parameters", [])}
    inner_out = {o["OutputKey"]: o["OutputValue"] for o in inner.get("Outputs", [])}
    got = (inner["StackStatus"], params, inner_out)
    want = ("CREATE_COMPLETE", {"Greeting": greeting}, {"GreetingEcho": greeting})
    assert got == want, f"launched stack {got!r}, expected {want!r}"

    # Deleting the stack terminates the product: the same reads now refuse its id.
    delete_stack(cf, launch_id)
    until_raises(lambda: role_sc.describe_provisioned_product(Id=physical))
    code, message = _refusal(lambda: role_sc.describe_provisioned_product(Id=physical))
    got = (code, (message or "").replace(physical, "<id>"))
    want = ("ResourceNotFoundException", "Provisioned product not found: <id>")
    assert got == want, f"DescribeProvisionedProduct after delete {got!r}, expected {want!r}"
    inner_status = cf.describe_stacks(StackName=out["UnitStack"])["Stacks"][0]["StackStatus"]
    assert inner_status == "DELETE_COMPLETE", f"launched stack is {inner_status!r} after delete"
    gone = until(
        lambda: [p["Id"] for p in paginate(
            sc, "scan_provisioned_products", "ProvisionedProducts",
            AccessLevelFilter={"Key": "Account", "Value": "self"}) if p["Name"] == n["unit"]],
        lambda r: r == [])
    assert gone == [], f"ScanProvisionedProducts still lists {gone!r} after the delete"

    delete_stack(cf, catalog_id)
    delete_stack(cf, source_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
