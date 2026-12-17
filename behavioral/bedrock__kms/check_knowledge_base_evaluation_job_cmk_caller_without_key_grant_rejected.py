"""knowledge-base-evaluation-job-cmk-caller-without-key-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "knowledge-base-evaluation-job-cmk-caller-without-key-grant-rejected"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

_EVALUATOR_ID = "amazon.nova-pro-v1:0"
_EMBEDDING_ID = "amazon.titan-embed-text-v2:0"
_TERMINAL = ("Completed", "Failed", "Stopped")
_REFUSED = (
    "ValidationException",
    "Session does not have permission to describe KMS keyArn.",
)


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _with_backoff(fn, *retry_codes: str, attempts: int = 8):
    """Call ``fn``, retrying only ``retry_codes`` (IAM propagation) with exponential backoff."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16)
    raise AssertionError("unreachable")


def _until_admitted(fn, refused: tuple[str, str], attempts: int = 8):
    """Call ``fn``, retrying only the exact (code, message) refusal a pending grant change lifts."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != refused or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16)
    raise AssertionError("unreachable")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stop_wait_delete(bedrock, job_arn: str) -> None:
    """Stop the job, wait for a terminal status, then delete it, so its key and bucket outlive it."""
    try:
        status = bedrock.get_evaluation_job(jobIdentifier=job_arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "InProgress":
        bedrock.stop_evaluation_job(jobIdentifier=job_arn)
    deadline = time.monotonic() + 600
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation job still {status!r} 600 s after stop")
        time.sleep(2)
        status = bedrock.get_evaluation_job(jobIdentifier=job_arn)["status"]
    errors = bedrock.batch_delete_evaluation_job(jobIdentifiers=[job_arn])["errors"]
    if errors:
        raise AssertionError(f"BatchDeleteEvaluationJob reported errors: {errors!r}")


def _delete_kb_and_wait(agent, kb_id: str) -> None:
    """Delete the knowledge base, then poll until it is gone, so its store and role outlive it."""
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 50
    while True:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("knowledge base still readable 50 s after its delete")
        time.sleep(2)


def _role(iam, ctx, name: str, principal: dict, policy: dict) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="base", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="base"), "NoSuchEntity"
        )
    )
    return arn


def _key_policy(account: str, region: str) -> dict:
    jobs = f"arn:aws:bedrock:{region}:{account}:evaluation-job/*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "EvaluationJobsUseKey",
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "ArnLike": {
                        "kms:EncryptionContext:evaluationJobArn": jobs,
                        "aws:SourceArn": jobs,
                    }
                },
            },
            {
                "Sid": "EvaluationJobsDescribeKey",
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "kms:DescribeKey",
                "Resource": "*",
                "Condition": {"ArnLike": {"aws:SourceArn": jobs}},
            },
        ],
    }


def _evaluator_profile(bedrock) -> str:
    """The system-defined inference profile that routes to the evaluator model in this Region."""
    for page in bedrock.get_paginator("list_inference_profiles").paginate(
        typeEquals="SYSTEM_DEFINED"
    ):
        for profile in page["inferenceProfileSummaries"]:
            pid = profile["inferenceProfileId"]
            # A geography profile keeps inference inside the Region's geography.
            if pid.endswith("." + _EVALUATOR_ID) and not pid.startswith("global."):
                return profile["inferenceProfileArn"]
    raise AssertionError(f"no system-defined inference profile routes to {_EVALUATOR_ID!r}")


def _kb_grant(key_arn: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
                "Resource": key_arn,
            }
        ],
    }


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A knowledge base evaluation job under a customer key is refused for a caller holding no
    grant on that key and leaves no job; granting the caller GenerateDataKey, Decrypt and
    DescribeKey on the key admits the identical retrieve-only evaluation request.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-evaluation-security-kms.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/knowledge-base-evaluation-create-ro.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    s3vectors = ctx.client("s3vectors")
    sts = ctx.client("sts")
    agent = ctx.client("bedrock-agent")
    bedrock = ctx.client("bedrock")
    evaluator_profile = _evaluator_profile(bedrock)
    embedding_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDING_ID}"

    key = kms.create_key(
        Description="sim2real knowledge base evaluation key",
        Policy=json.dumps(_key_policy(ctx.account, ctx.region)),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    bucket = ctx.unique_name("sim2real-xsvc-kbevalkms-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    turn = {
        "prompt": {"content": [{"text": "Which gas do plants absorb from the air?"}]},
        "referenceResponses": [{"content": [{"text": "Plants absorb carbon dioxide."}]}],
    }
    s3.put_object(
        Bucket=bucket,
        Key="data/turns.jsonl",
        Body=json.dumps({"conversationTurns": [turn]}) + "\n",
    )

    vector_bucket = ctx.unique_name("sim2real-xsvc-kbvec-").lower()
    s3vectors.create_vector_bucket(vectorBucketName=vector_bucket)
    ctx.on_cleanup(
        _teardown(
            lambda b=vector_bucket: s3vectors.delete_vector_bucket(vectorBucketName=b),
            "NotFoundException",
        )
    )
    index = "passages"
    s3vectors.create_index(
        vectorBucketName=vector_bucket,
        indexName=index,
        dataType="float32",
        dimension=1024,
        distanceMetric="cosine",
    )
    ctx.on_cleanup(
        _teardown(
            lambda b=vector_bucket: s3vectors.delete_index(vectorBucketName=b, indexName=index),
            "NotFoundException",
        )
    )
    index_arn = s3vectors.get_index(vectorBucketName=vector_bucket, indexName=index)["index"][
        "indexArn"
    ]
    vector_bucket_arn = s3vectors.get_vector_bucket(vectorBucketName=vector_bucket)[
        "vectorBucket"
    ]["vectorBucketArn"]

    kb_role_arn = _role(
        iam,
        ctx,
        ctx.unique_name("sim2real-xsvc-kbrole-"),
        {"Service": "bedrock.amazonaws.com"},
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": embedding_arn},
                {
                    "Effect": "Allow",
                    "Action": ["s3vectors:GetIndex", "s3vectors:QueryVectors",
                               "s3vectors:GetVectors", "s3vectors:PutVectors",
                               "s3vectors:DeleteVectors", "s3vectors:ListVectors"],
                    "Resource": [vector_bucket_arn, index_arn],
                },
            ],
        },
    )
    kb_id = _with_backoff(
        lambda: agent.create_knowledge_base(
            name=ctx.unique_name("sim2real-xsvc-kb-"),
            roleArn=kb_role_arn,
            knowledgeBaseConfiguration={
                "type": "VECTOR",
                "vectorKnowledgeBaseConfiguration": {"embeddingModelArn": embedding_arn},
            },
            storageConfiguration={
                "type": "S3_VECTORS",
                "s3VectorsConfiguration": {"vectorBucketArn": vector_bucket_arn,
                                           "indexArn": index_arn},
            },
            tags={"sim2real": CHECK},
        ),
        "ValidationException",
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(lambda k=kb_id: _delete_kb_and_wait(agent, k))
    deadline = time.monotonic() + 180
    while agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("knowledge base did not become ACTIVE within 180 s")
        time.sleep(2)
    kb_arn = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:knowledge-base/{kb_id}"

    service_role_arn = _role(
        iam,
        ctx,
        ctx.unique_name("sim2real-xsvc-kbevalsvc-"),
        {"Service": "bedrock.amazonaws.com"},
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                },
                {
                    "Effect": "Allow",
                    "Action": "bedrock:InvokeModel",
                    "Resource": [
                        evaluator_profile,
                        f"arn:aws:bedrock:*::foundation-model/{_EVALUATOR_ID}",
                    ],
                },
                {"Effect": "Allow", "Action": "bedrock:Retrieve", "Resource": kb_arn},
                {
                    "Effect": "Allow",
                    "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
                    "Resource": key_arn,
                },
            ],
        },
    )

    caller_role = ctx.unique_name("sim2real-xsvc-kbevalcaller-")
    caller_role_arn = _role(
        iam,
        ctx,
        caller_role,
        {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "bedrock:CreateEvaluationJob",
                        "bedrock:GetEvaluationJob",
                        "bedrock:ListEvaluationJobs",
                        "bedrock:TagResource",
                    ],
                    "Resource": "*",
                },
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": service_role_arn},
            ],
        },
    )
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=caller_role_arn, RoleSessionName="kbeval")["Credentials"],
        "AccessDenied",
    )
    caller = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
            "aws_session_token": session["SessionToken"],
        },
    )

    job_name = ctx.unique_name("sim2real-xsvc-kbeval-")

    def create_job():
        return caller.create_evaluation_job(
            jobName=job_name,
            roleArn=service_role_arn,
            customerEncryptionKeyId=key_arn,
            applicationType="RagEvaluation",
            evaluationConfig={
                "automated": {
                    "datasetMetricConfigs": [
                        {
                            "taskType": "General",
                            "dataset": {
                                "name": "photosynthesis",
                                "datasetLocation": {"s3Uri": f"s3://{bucket}/data/turns.jsonl"},
                            },
                            "metricNames": ["Builtin.ContextRelevance"],
                        }
                    ],
                    "evaluatorModelConfig": {
                        "bedrockEvaluatorModels": [{"modelIdentifier": evaluator_profile}]
                    },
                }
            },
            inferenceConfig={
                "ragConfigs": [
                    {
                        "knowledgeBaseConfig": {
                            "retrieveConfig": {
                                "knowledgeBaseId": kb_id,
                                "knowledgeBaseRetrievalConfiguration": {
                                    "vectorSearchConfiguration": {"numberOfResults": 2}
                                },
                            }
                        }
                    }
                ]
            },
            outputDataConfig={"s3Uri": f"s3://{bucket}/out/"},
            jobTags=[{"key": "sim2real", "value": CHECK}],
        )

    # The caller's Bedrock and PassRole grants are live once ListEvaluationJobs answers.
    # A fresh session token is recognized everywhere shortly after it is issued.
    _with_backoff(
        lambda: caller.list_evaluation_jobs(nameContains=job_name),
        "AccessDeniedException",
        "UnrecognizedClientException",
    )

    got = _refusal(create_job)
    assert got == _REFUSED, f"refusal was {got!r}"
    listed = bedrock.list_evaluation_jobs(nameContains=job_name)["jobSummaries"]
    assert [j["jobName"] for j in listed] == [], f"a refused create left jobs: {listed!r}"

    iam.put_role_policy(
        RoleName=caller_role, PolicyName="key-use", PolicyDocument=json.dumps(_kb_grant(key_arn))
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=caller_role: iam.delete_role_policy(RoleName=r, PolicyName="key-use"),
            "NoSuchEntity",
        )
    )

    # The new grant reaches the key check eventually; the same request converges to success.
    job_arn = _until_admitted(create_job, _REFUSED)["jobArn"]
    ctx.on_cleanup(lambda j=job_arn: _stop_wait_delete(bedrock, j))

    job = bedrock.get_evaluation_job(jobIdentifier=job_arn)
    assert job.get("customerEncryptionKeyId") == key_arn, (
        f"job reports customerEncryptionKeyId {job.get('customerEncryptionKeyId')!r}, "
        f"expected the key the request named"
    )
    assert job.get("applicationType") == "RagEvaluation", (
        f"job reports applicationType {job.get('applicationType')!r}, expected 'RagEvaluation'"
    )
    rag = job["inferenceConfig"]["ragConfigs"][0]["knowledgeBaseConfig"]["retrieveConfig"]
    assert rag["knowledgeBaseId"] == kb_id, "job names a knowledge base other than the one created"

    # Stop the admitted job in-band so the key, bucket and knowledge base are released first.
    bedrock.stop_evaluation_job(jobIdentifier=job_arn)
    deadline = time.monotonic() + min(600, ctx.time_left() - 90)
    status = bedrock.get_evaluation_job(jobIdentifier=job_arn)["status"]
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation job still {status!r} after its stop")
        time.sleep(2)
        status = bedrock.get_evaluation_job(jobIdentifier=job_arn)["status"]
    assert status == "Stopped", f"stopped job ended {status!r}, expected 'Stopped'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
