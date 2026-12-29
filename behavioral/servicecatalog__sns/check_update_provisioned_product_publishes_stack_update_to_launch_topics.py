"""update-provisioned-product-publishes-stack-update-to-launch-topics."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-provisioned-product-publishes-stack-update-to-launch-topics"
GROUP = "stack-notifications"
SERVICES = ["servicecatalog", "sns"]

_VERSIONS = {
    "v1.json": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "v2.json": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
                "Added": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_FIELD = re.compile(r"^(\w+)='(.*)'$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _template_urls(ctx, s3) -> dict:
    """Stage both template versions in a bucket of this run; key -> object URL."""
    bucket = ctx.unique_name("sim2real-xsvc-scu-").lower()[:63]
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    urls = {}
    for key, resources in _VERSIONS.items():
        body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
        s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(body).encode())
        urls[key] = ctx.s3_object_url(
            f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}", bucket, key)
    return urls


def _subscribed_queue(ctx, sns, sqs) -> tuple:
    """A topic whose raw deliveries land in a queue of this run. Returns (topic_arn, queue_url)."""
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-scu-q-")[:80],
        tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-scu-t-")[:256],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(grant)})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    _await_wired(sns, sqs, topic_arn, queue_url)
    return topic_arn, queue_url


def _await_wired(sns, sqs, topic_arn: str, queue_url: str) -> None:
    """Publish a marker and wait for it in the queue, so the subscription is known to deliver."""
    marker = uuid.uuid4().hex
    sns.publish(TopicArn=topic_arn, Message=marker)
    deadline = time.monotonic() + 120
    while True:
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        for msg in msgs:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        if any(m["Body"] == marker for m in msgs):
            return
        if time.monotonic() > deadline:
            raise AssertionError("a message published to the topic never reached the queue")


def _end_user(ctx, topic_arn: str) -> tuple:
    """A role of this run that the portfolio grants; returns (its Service Catalog client, ARN)."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-scu-u-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["servicecatalog:*", "cloudformation:*"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="launch", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="launch"), "NoSuchEntity"))
    sts = ctx.client("sts")
    creds = None
    for attempt in range(10):  # a new role becomes assumable only after IAM propagation
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="launcher")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    client = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # the inline policy reaches the session after propagation too
        try:
            client.list_portfolios()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return client, role_arn


def _wait_record(sc, record_id: str, budget_s: float) -> dict:
    """Poll a record until it leaves its in-progress states."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = sc.describe_record(Id=record_id)["RecordDetail"]
        if detail["Status"] not in ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR"):
            return detail
        if time.monotonic() > deadline:
            raise AssertionError(f"record still {detail['Status']!r} after {budget_s}s")
        time.sleep(2)


def _terminate(sc, pp_id: str) -> None:
    """Terminate the provisioned product and wait until it no longer describes."""
    deadline = time.monotonic() + 240
    while True:  # a product still under change refuses termination
        try:
            state = sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state not in ("UNDER_CHANGE", "PLAN_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the provisioned product is still {state!r} after 240s")
        time.sleep(2)
    try:
        sc.terminate_provisioned_product(
            ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        try:
            sc.describe_provisioned_product(Id=pp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("provisioned product still present 240s after terminate")
        time.sleep(2)


def _stack_events(sqs, queue_url: str) -> list:
    """Every CloudFormation stack notification waiting in the queue, as field dictionaries."""
    found = []
    for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        fields = {}
        for line in msg["Body"].splitlines():
            m = _FIELD.match(line.strip())
            if m:
                fields[m.group(1)] = m.group(2)
        found.append(fields)
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return found


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateProvisionedProduct to a new artifact updates the same stack, and its UPDATE_COMPLETE
    and the added resource's events reach the topic named in the launch's NotificationArns.
    """
    s3, sns, sqs = ctx.client("s3"), ctx.client("sns"), ctx.client("sqs")
    sc_admin = ctx.client("servicecatalog")
    topic_arn, queue_url = _subscribed_queue(ctx, sns, sqs)
    urls = _template_urls(ctx, s3)
    sc, role_arn = _end_user(ctx, topic_arn)

    created = sc_admin.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scu-p-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "one", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": urls["v1.json"]}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    product_id = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact_id = created["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc_admin.delete_product(Id=product_id),
                             "ResourceNotFoundException"))
    portfolio_id = sc_admin.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scu-f-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc_admin.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    second_id = sc_admin.create_provisioning_artifact(
        ProductId=product_id, IdempotencyToken=uuid.uuid4().hex,
        Parameters={"Name": "two", "Type": "CLOUD_FORMATION_TEMPLATE",
                    "Info": {"LoadTemplateFromURL": urls["v2.json"]}})["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc_admin.delete_provisioning_artifact(
        ProductId=product_id, ProvisioningArtifactId=second_id), "ResourceNotFoundException"))
    sc_admin.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_teardown(lambda: sc_admin.disassociate_product_from_portfolio(
        ProductId=product_id, PortfolioId=portfolio_id), "ResourceNotFoundException"))
    sc_admin.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=role_arn, PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc_admin.disassociate_principal_from_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=role_arn), "ResourceNotFoundException"))

    path_id = None
    deadline = time.monotonic() + 120
    while path_id is None:  # the principal's grant reaches its launch paths after a moment
        paths = sc.list_launch_paths(ProductId=product_id).get("LaunchPathSummaries", [])
        mine = [p["Id"] for p in paths if p["Id"]]
        if mine:
            path_id = mine[0]
        elif time.monotonic() > deadline:
            raise AssertionError(f"no launch path for the product after 120s: {paths!r}")
        else:
            time.sleep(2)

    record = sc.provision_product(
        ProductId=product_id, ProvisioningArtifactId=artifact_id, PathId=path_id,
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-scu-pp-"),
        ProvisionToken=uuid.uuid4().hex, NotificationArns=[topic_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RecordDetail"]
    pp_id = record["ProvisionedProductId"]
    ctx.on_cleanup(lambda: _terminate(sc, pp_id))

    final = _wait_record(sc, record["RecordId"], budget_s=240)
    assert final["Status"] == "SUCCEEDED", (
        f"provisioning record ended {final['Status']!r}: {final.get('RecordErrors')!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in
               sc.get_provisioned_product_outputs(ProvisionedProductId=pp_id)["Outputs"]}
    stack_arn = outputs.get("CloudformationStackARN") or ""
    assert re.fullmatch(r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[^/]+/[0-9a-f-]{36}",
                        stack_arn), f"no stack ARN among the provisioned product outputs: {sorted(outputs)!r}"
    stack_name = stack_arn.split(":stack/", 1)[1].split("/", 1)[0]

    events = []
    deadline = time.monotonic() + 120
    while not any(e.get("LogicalResourceId") == stack_name
                  and e.get("ResourceStatus") == "CREATE_COMPLETE" for e in events):
        if time.monotonic() > deadline:
            raise AssertionError("the launch's CREATE_COMPLETE never reached the topic in 120s")
        events.extend(_stack_events(sqs, queue_url))

    update = sc.update_provisioned_product(
        ProvisionedProductId=pp_id, ProductId=product_id, ProvisioningArtifactId=second_id,
        PathId=path_id, UpdateToken=uuid.uuid4().hex)["RecordDetail"]
    assert update["RecordType"] == "UPDATE_PROVISIONED_PRODUCT", (
        f"the update opened a record of type {update['RecordType']!r}")
    finished = _wait_record(sc, update["RecordId"], budget_s=240)
    assert finished["Status"] == "SUCCEEDED", (
        f"the update record ended {finished['Status']!r}: {finished.get('RecordErrors')!r}")
    now = sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
    assert now["ProvisioningArtifactId"] == second_id, (
        "the provisioned product does not report the artifact it was updated to")

    deadline = time.monotonic() + 120
    while True:
        events.extend(_stack_events(sqs, queue_url))
        updated = [e for e in events if e.get("LogicalResourceId") == stack_name
                   and e.get("ResourceStatus") == "UPDATE_COMPLETE"]
        added = [e for e in events if e.get("LogicalResourceId") == "Added"
                 and e.get("ResourceStatus") == "CREATE_COMPLETE"]
        if updated and added:  # SNS does not order deliveries, so wait for both
            break
        if time.monotonic() > deadline:
            seen = sorted({(e.get("LogicalResourceId"), e.get("ResourceStatus")) for e in events})
            raise AssertionError(
                f"the stack's UPDATE_COMPLETE and the added resource's CREATE_COMPLETE did not "
                f"both reach the topic within 120s; saw {seen!r}")
    assert updated[0].get("StackId") == stack_arn, (
        "the update event names a stack other than the one the launch created")
    assert added[0].get("StackId") == stack_arn, (
        "the added resource's event names a stack other than the updated one")
    others = sorted({e["StackId"] for e in events if "StackId" in e} - {stack_arn})
    assert others == [], f"the topic received events for other stacks: {len(others)} stack id(s)"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
