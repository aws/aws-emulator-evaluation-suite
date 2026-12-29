"""provisioned-product-notification-arns-deliver-stack-events."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioned-product-notification-arns-deliver-stack-events"
GROUP = "eventing"
SERVICES = ["cloudformation", "servicecatalog", "sns", "sqs"]

_PRODUCT_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 20.0))


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _end_user(ctx, topic_arns: list) -> tuple:
    """An IAM role of this check that launches the product, and a Service Catalog client as it."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-scn-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": ctx.account}}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["servicecatalog:*", "cloudformation:*"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arns},
        # Granting a portfolio to a role makes Service Catalog read that role as the caller.
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="launch", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="launch"), "NoSuchEntity"))
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="launcher")["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy becomes assumable only after IAM propagation.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):
        try:
            sc.list_portfolios()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return sc, arn


def _partition(ctx) -> str:
    """The partition of this account, read from the caller's own ARN."""
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):(?:sts|iam)::{ctx.account}:\S+", caller)
    assert shape, f"the caller ARN has shape {re.sub(r'[0-9]', '9', caller)!r}"
    return shape.group(1)


def _inbox(ctx, sns, sqs, partition: str) -> tuple:
    """A topic fanned out to a queue of this check; returns (topic_arn, queue_url)."""
    topic_name = ctx.unique_name("sim2real-xsvc-scn-")
    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:{partition}:sns:{ctx.region}:{ctx.account}:{re.escape(topic_name)}", topic_arn), (
        f"CreateTopic returned an ARN that does not name topic {topic_name!r} in this account")
    queue_name = ctx.unique_name("sim2real-xsvc-scn-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue_name)}", queue_url), (
        f"CreateQueue returned a URL that does not end in /<account>/{queue_name}")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return topic_arn, queue_url


def _catalog_entry(ctx, sc, s3, principal: str) -> tuple:
    """A product in a portfolio granted to ``principal``; returns (product, artifact, path)."""
    bucket = ctx.unique_name("sim2real-xsvc-scn-")
    where = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="beacon.json", Body=json.dumps(_PRODUCT_TEMPLATE).encode())
    url = ctx.s3_object_url(
        f"https://s3.{ctx.region}.amazonaws.com/{bucket}/beacon.json", bucket, "beacon.json")

    made = sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scn-"), Owner="sim2real", ProductType="CLOUD_FORMATION_TEMPLATE",
        ProvisioningArtifactParameters={
            "Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE", "Info": {"LoadTemplateFromURL": url}},
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}])
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact = made["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product), "ResourceNotFoundException"))
    assert re.fullmatch(r"prod-[a-z0-9]+", product), f"product id {product!r} is not prod-..."
    assert re.fullmatch(r"pa-[a-z0-9]+", artifact), f"artifact id {artifact!r} is not pa-..."

    folio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scn-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=folio), "ResourceNotFoundException"))
    assert re.fullmatch(r"port-[a-z0-9]+", folio), f"portfolio id {folio!r} is not port-..."
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=folio)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=folio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(
        PortfolioId=folio, PrincipalARN=principal, PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=folio, PrincipalARN=principal), "ResourceNotFoundException"))

    deadline = time.monotonic() + _bounded(ctx, 120.0)
    pause = 1.0
    while True:
        try:
            paths = sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            # The new product may not be visible to the grantee's session yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            paths = []
        if paths:
            path = paths[0]["Id"]
            assert re.fullmatch(r"lpv\d*-[a-z0-9]+", path), f"launch path id {path!r} is not lpv..."
            return product, artifact, path
        assert time.monotonic() < deadline, f"product {product!r} never gained a launch path"
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _settle(ctx, sc, pp_id: str) -> dict:
    deadline = time.monotonic() + _bounded(ctx, 300.0)
    pause = 1.0
    while True:
        detail = sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
        if detail["Status"] in ("AVAILABLE", "ERROR", "TAINTED"):
            return detail
        assert time.monotonic() < deadline, (
            f"provisioned product stayed {detail['Status']!r} past its wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _gone(ctx, sc, pp_id: str) -> None:
    """Terminate the provisioned product and wait until Service Catalog no longer knows it."""
    try:
        sc.terminate_provisioned_product(
            ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _bounded(ctx, 300.0)
    pause = 1.0
    while True:
        try:
            sc.describe_provisioned_product(Id=pp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"provisioned product {pp_id!r} still exists after terminate")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _fields(body: str) -> tuple:
    """(TopicArn, Subject, {key: value}) of one SNS-wrapped CloudFormation notification."""
    envelope = json.loads(body)
    pairs = {}
    for line in envelope["Message"].splitlines():
        key, sep, value = line.partition("=")
        if sep:
            pairs[key] = value.strip("'")
    return envelope.get("TopicArn"), envelope.get("Subject"), pairs


def _collect(ctx, sqs, queue_url: str, seen: list, want: tuple, cap: float) -> None:
    """Receive into ``seen`` until an event with (LogicalResourceId, ResourceStatus) ``want``."""
    deadline = time.monotonic() + _bounded(ctx, cap)
    while not any((p.get("LogicalResourceId"), p.get("ResourceStatus")) == want
                  for _, _, p in seen):
        assert time.monotonic() < deadline, (
            f"no {want!r} notification reached the queue; saw "
            f"{sorted({(p.get('LogicalResourceId'), p.get('ResourceStatus')) for _, _, p in seen})!r}")
        got = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get("Messages", [])
        for msg in got:
            seen.append(_fields(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """NotificationArns on ProvisionProduct become the stack's notification topics: the stack's own
    create and delete events, and its resource's, reach a queue subscribed to the topic.
    """
    partition = _partition(ctx)
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    cfn = ctx.client("cloudformation")

    topic_arn, queue_url = _inbox(ctx, sns, sqs, partition)
    sc, principal = _end_user(ctx, [topic_arn])
    product, artifact, path = _catalog_entry(ctx, sc, s3, principal)

    record = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path,
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-scn-"),
        ProvisionToken=uuid.uuid4().hex, NotificationArns=[topic_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RecordDetail"]
    pp_id = record["ProvisionedProductId"]
    ctx.on_cleanup(lambda: _gone(ctx, sc, pp_id))
    assert re.fullmatch(r"pp-[a-z0-9]+", pp_id), f"provisioned product id {pp_id!r} is not pp-..."

    detail = _settle(ctx, sc, pp_id)
    assert detail["Status"] == "AVAILABLE", (
        f"provisioning ended {detail['Status']!r}: {detail.get('StatusMessage')!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in
               sc.get_provisioned_product_outputs(ProvisionedProductId=pp_id)["Outputs"]}
    stack_arn = outputs.get("CloudformationStackARN")
    assert stack_arn, f"no CloudformationStackARN among outputs {sorted(outputs)!r}"
    arn_shape = re.fullmatch(
        rf"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:stack/([A-Za-z][-A-Za-z0-9]*)/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", stack_arn)
    assert arn_shape, "CloudformationStackARN is not a stack ARN of this account and Region"

    stack = cfn.describe_stacks(StackName=stack_arn)["Stacks"][0]
    assert stack["NotificationARNs"] == [topic_arn], (
        f"the stack notifies {stack['NotificationARNs']!r}, expected exactly the topic "
        f"passed to ProvisionProduct, {topic_arn!r}")
    stack_name = stack["StackName"]
    assert stack_name == arn_shape.group(1), (
        f"the stack is named {stack_name!r}, not the name in its ARN, {arn_shape.group(1)!r}")
    assert stack["StackId"] == stack_arn, "DescribeStacks gave a StackId other than the output ARN"

    def graded(phase: str) -> None:
        """Every message came through the topic about this stack, and ``phase`` covers both."""
        for topic, subject, pairs in seen:
            assert topic == topic_arn, "a notification came from a topic other than the one passed"
            assert subject == "AWS CloudFormation Notification", (
                f"a notification carried subject {subject!r}")
            assert pairs.get("StackId") == stack_arn, (
                "a notification names a StackId other than the provisioned stack's")
            assert pairs.get("StackName") == stack_name, (
                f"a notification names stack {pairs.get('StackName')!r}, expected {stack_name!r}")
        kinds = {(p.get("LogicalResourceId"), p.get("ResourceType")) for _, _, p in seen
                 if p.get("ResourceStatus") == phase}
        assert kinds == {(stack_name, "AWS::CloudFormation::Stack"),
                         ("Beacon", "AWS::CloudFormation::WaitConditionHandle")}, (
            f"{phase} notifications covered {sorted(kinds)!r}, expected the stack and Beacon")

    seen: list = []
    _collect(ctx, sqs, queue_url, seen, (stack_name, "CREATE_COMPLETE"), 180.0)
    _collect(ctx, sqs, queue_url, seen, ("Beacon", "CREATE_COMPLETE"), 60.0)
    graded("CREATE_COMPLETE")

    _gone(ctx, sc, pp_id)
    _collect(ctx, sqs, queue_url, seen, (stack_name, "DELETE_COMPLETE"), 180.0)
    _collect(ctx, sqs, queue_url, seen, ("Beacon", "DELETE_COMPLETE"), 60.0)
    graded("DELETE_COMPLETE")
    try:
        cfn.describe_stacks(StackName=stack_name)
        raise AssertionError(f"stack {stack_name!r} still describes after terminate")
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err["Message"])
    assert got == ("ValidationError", f"Stack with id {stack_name} does not exist"), (
        f"reading the terminated stack by name gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
