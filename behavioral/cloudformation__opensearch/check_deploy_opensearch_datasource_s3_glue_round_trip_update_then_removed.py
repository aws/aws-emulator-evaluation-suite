"""deploy-opensearch-datasource-s3-glue-round-trip-update-then-removed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-opensearch-datasource-s3-glue-round-trip-update-then-removed"
GROUP = "deploy"
SERVICES = ["cloudformation", "opensearch"]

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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]




def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text



def expect_error(fn, code, template, account, *names):
    """Assert ``fn()`` raises exactly ``code`` with a message equal to ``template`` once masked.

    The account and run names in the message become ``<account>`` and ``<name>``; nothing else.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message", ""), account, *names))
        assert got == (code, template), f"expected {(code, template)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the prerequisites, the template, then run(). ----

_ENGINE = "OpenSearch_2.19"  # direct-query data sources need OpenSearch 2.13 or later
_DOMAIN_READY_S = 1500.0
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "directquery.opensearchservice.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _glue_reader_role(ctx, iam, partition):
    """A role the direct-query principal may assume, allowed only to read this account's catalog."""
    name = ctx.unique_name("sim2real-dqrole-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real direct-query catalog reader",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    catalog = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables"],
        "Resource": [f"{catalog}:catalog", f"{catalog}:database/*", f"{catalog}:table/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="catalog-read", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="catalog-read"),
        "NoSuchEntity"))
    return arn


def _small_domain(ctx, osvc):
    """A one-node private-by-policy domain on an engine that serves direct queries; ready on return."""
    name = ctx.unique_name("sim2real-dqs-")  # 25 characters, inside the 28 a domain name allows
    osvc.create_domain(
        DomainName=name, EngineVersion=_ENGINE,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: osvc.delete_domain(DomainName=n),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _DOMAIN_READY_S
    delay = 2.0
    while True:
        status = osvc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Created") and not status.get("Processing") and status.get("Endpoint"):
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still processing after {_DOMAIN_READY_S:.0f}s")
        # A new domain takes minutes: back off from 2 s to 30 s to keep the reads few.
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _template(domain, source, description, role_arn, with_source=True):
    resources = {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    outputs = {}
    if with_source:
        resources["Source"] = {"Type": "AWS::OpenSearch::DataSource", "Properties": {
            "DomainName": domain,
            "Name": source,
            "Description": description,
            "DataSourceType": {"S3GlueDataCatalog": {"RoleArn": role_arn}},
        }}
        outputs = {
            "SourceRef": {"Value": {"Ref": "Source"}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Source", "Arn"]}},
            "SourceStatus": {"Value": {"Fn::GetAtt": ["Source", "Status"]}},
        }
    body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)


def _listed(osvc, domain):
    """ListDataSources of the domain as {name: entry}."""
    # The member is left out of the answer when the domain holds no data source.
    return {d["Name"]: d for d in osvc.list_data_sources(DomainName=domain).get("DataSources", [])}


# The refusal for a data-source name the domain does not hold, its name masked as <name>.
_GONE = ("ValidationException", "DataSource with name <name> doesn't exist.")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked OpenSearch S3/Glue data source reads back through OpenSearch, updates in place.

    Ref and GetAtt match the source's ARN and status; dropping it from the stack removes it from a
    domain that still answers, and every data-source call on the removed name is refused.
    """
    cf = ctx.client("cloudformation")
    osvc = ctx.client("opensearch")
    iam = ctx.client("iam")
    partition = cf.meta.partition
    role_arn = _glue_reader_role(ctx, iam, partition)
    domain = _small_domain(ctx, osvc)
    domain_arn = osvc.describe_domain(DomainName=domain)["DomainStatus"]["ARN"]
    source = ctx.unique_name("sim2real_dq_")
    want_arn = f"{domain_arn}/datasource/{source}"
    glue = {"S3GlueDataCatalog": {"RoleArn": role_arn}}

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfndq-rt-"),
                            _template(domain, source, "catalog reader one", role_arn))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert (out["SourceRef"], out["SourceArn"]) == (want_arn, want_arn), (
        f"Ref {out['SourceRef']!r} and GetAtt Arn {out['SourceArn']!r}, expected {want_arn!r}"
    )
    want = {"Name": source, "Description": "catalog reader one", "DataSourceType": glue,
            "Status": "ACTIVE"}
    listed = until(lambda: _listed(osvc, domain), lambda d: source in d)
    assert listed == {source: want}, f"ListDataSources of the domain {listed!r}, want {want!r}"
    got = osvc.get_data_source(DomainName=domain, Name=source)
    got.pop("ResponseMetadata", None)
    assert got == want, f"GetDataSource {got!r}, expected {want!r}"
    assert out["SourceStatus"] == got["Status"], (
        f"GetAtt Status {out['SourceStatus']!r} vs GetDataSource {got['Status']!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, source, "catalog reader two", role_arn))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    after = until(lambda: osvc.get_data_source(DomainName=domain, Name=source),
                  lambda r: r.get("Description") == "catalog reader two")
    after.pop("ResponseMetadata", None)
    assert after == {**want, "Description": "catalog reader two"}, f"after update {after!r}"
    assert stack_outputs(cf, stack_id)["SourceRef"] == want_arn, "Ref moved on an in-place update"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, source, "", role_arn, with_source=False))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "UPDATE_COMPLETE", f"source-dropping update ended {status!r}"
    remaining = until(lambda: _listed(osvc, domain), lambda d: source not in d)
    assert remaining == {}, f"the domain still lists data sources {sorted(remaining)!r}"
    assert osvc.describe_domain(DomainName=domain)["DomainStatus"]["DomainName"] == domain, (
        "the domain no longer answers after its data source was dropped"
    )
    expect_error(lambda: osvc.get_data_source(DomainName=domain, Name=source),
                 *_GONE, ctx.account, source)
    expect_error(lambda: osvc.update_data_source(DomainName=domain, Name=source,
                                                 DataSourceType=glue),
                 *_GONE, ctx.account, source)
    expect_error(lambda: osvc.delete_data_source(DomainName=domain, Name=source),
                 *_GONE, ctx.account, source)
    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
