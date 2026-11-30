"""refarch-glue-pipeline-source-and-deploy-configuration-round-trips."""
from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-pipeline-source-and-deploy-configuration-round-trips"
GROUP = 'environment-fidelity'
SERVICES = ['codepipeline', 'codecommit', 'glue']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """GetPipeline returns the Source/Deploy declaration with values intact (UserParameters as the
    exact string sent), defaults applied (version 1, SUPERSEDED, empty artifact lists), and the
    artifact store as sent.
    """
    cc = ctx.client('codecommit')
    cp = ctx.client('codepipeline')
    glue = ctx.client('glue')
    iam = ctx.client('iam')
    lam = ctx.client('lambda')

    repo = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=repo)
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    bucket = _artifact_bucket(ctx)
    job = _glue_job(ctx, glue, iam, bucket)
    launcher = _launcher(ctx, iam, lam, job['role']['arn'])
    pipe = _pipeline(ctx, cp, iam, bucket, repo, launcher, job['name'], job['role']['name'])

    got = cp.get_pipeline(name=pipe['name'])['pipeline']

    assert got['pipelineType'] == 'V2', (
        f'pipelineType came back {got["pipelineType"]!r}, expected V2'
    )
    assert got['version'] == 1, (
        f'version came back {got["version"]!r}, expected the applied default 1'
    )
    assert got['executionMode'] == 'SUPERSEDED', (
        f'executionMode came back {got["executionMode"]!r}, expected the applied default SUPERSEDED — '
        f'no executionMode was sent, and the mode decides whether a second push supersedes the first'
    )
    assert got['artifactStore'] == {'type': 'S3', 'location': bucket}, (
        f'artifactStore came back {got["artifactStore"]!r}, expected exactly the S3 map that was sent'
    )
    assert [s['name'] for s in got['stages']] == ['Source', 'Deploy'], (
        f'the stages came back as {[s["name"] for s in got["stages"]]!r}, expected Source then Deploy '
        f'in declaration order — the order IS the execution order'
    )

    source = [s for s in got['stages'] if s['name'] == 'Source'][0]['actions'][0]
    assert source['actionTypeId'] == {'category': 'Source', 'owner': 'AWS',
                                      'provider': 'CodeCommit', 'version': '1'}, (
        f'the Source actionTypeId came back {source["actionTypeId"]!r}, expected the four-part '
        f'CodeCommit identity as sent — Provider is the first thing the diagnosis reads'
    )
    assert source['configuration']['RepositoryName'] == repo, (
        f'the Source action names repository {source["configuration"]["RepositoryName"]!r}, expected '
        f'{repo!r}'
    )
    assert source['configuration']['BranchName'] == 'main', (
        f'the Source action names branch {source["configuration"]["BranchName"]!r}, expected main — '
        f'this is the branch whose absence stops the pipeline'
    )
    assert source['outputArtifacts'] == [{'name': 'src'}], (
        f'the Source action came back with outputArtifacts {source["outputArtifacts"]!r}'
    )
    assert source['inputArtifacts'] == [], (
        f'the Source action came back with inputArtifacts {source["inputArtifacts"]!r}; none was sent, '
        f'so the key must be present and empty rather than absent'
    )

    deploy = [s for s in got['stages'] if s['name'] == 'Deploy'][0]['actions'][0]
    assert deploy['actionTypeId'] == {'category': 'Invoke', 'owner': 'AWS',
                                     'provider': 'Lambda', 'version': '1'}, (
        f'the Deploy actionTypeId came back {deploy["actionTypeId"]!r}, expected the Lambda invoke '
        f'identity as sent'
    )
    assert deploy['configuration']['FunctionName'] == launcher, (
        f'the Deploy action names function {deploy["configuration"]["FunctionName"]!r}, expected '
        f'{launcher!r}'
    )
    raw = deploy['configuration']['UserParameters']
    assert raw == pipe['user_params'], (
        f'UserParameters came back {raw!r}, expected the exact string {pipe["user_params"]!r}. It is '
        f'an opaque STRING that the launcher calls json.loads on at runtime, so re-serialising it — '
        f'even to equivalent JSON — changes bytes the handler depends on'
    )
    assert isinstance(raw, str), (
        f'UserParameters came back as {type(raw).__name__}, expected a string; unwrapping it into an '
        f'object makes the launcher\'s json.loads raise'
    )
    parsed = json.loads(raw)
    assert parsed == {'glue_job_name': job['name'], 'glue_role': job['role']['name']}, (
        f'UserParameters parses to {parsed!r}, expected the glue job name and the WORKER ROLE NAME — '
        f'the role travels as a name and not an ARN, which is what the launcher passes to CreateJob'
    )
    assert deploy['inputArtifacts'] == [{'name': 'src'}], (
        f'the Deploy action came back with inputArtifacts {deploy["inputArtifacts"]!r}; it consumes '
        f'the Source stage\'s output and the wiring between the two stages is that name'
    )
    assert deploy['outputArtifacts'] == [], (
        f'the Deploy action came back with outputArtifacts {deploy["outputArtifacts"]!r}, expected an '
        f'empty list'
    )

    # The paginated listing must find it exactly once: a pipeline name is unique per account+region.
    names = _pipeline_names(cp)
    assert names.count(pipe['name']) == 1, (
        f'{pipe["name"]!r} appears {names.count(pipe["name"])} times across {len(names)} pipelines'
    )


def _pipeline_names(cp) -> list:
    """Every pipeline name, across all pages."""
    out: list = []
    if cp.can_paginate('list_pipelines'):
        for page in cp.get_paginator('list_pipelines').paginate():
            out.extend(p['name'] for p in page['pipelines'])
    else:
        out = [p['name'] for p in cp.list_pipelines()['pipelines']]
    return out


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _retry_while(ctx, call, codes, *, total_s, description):
    """Retry call() every 2 s while it fails with one of `codes` (a fresh IAM role is not yet
    usable and no API reports when it is), up to total_s capped by the run's remaining time."""
    left = ctx.time_left()
    timeout_s = total_s if left is None else max(1.0, min(total_s, left - 5.0))
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response['Error']['Code'] not in codes:
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f'{description} never succeeded within {timeout_s:.0f}s: {exc}') from exc
        time.sleep(2)


def _error_code(fn) -> str:
    """The error code fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code']
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


def _role(ctx, iam, service: str, prefix: str, inline: dict | None = None) -> dict:
    name = ctx.unique_name(prefix)
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': service}, 'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName='inline',
                            PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName='inline'))
    return {'name': name, 'arn': arn}


def _artifact_bucket(ctx) -> str:
    """The pipeline artifact store, emptied explicitly on cleanup since a non-empty bucket
    cannot be deleted.
    """
    s3 = ctx.client('s3')
    bucket = ctx.unique_name('sim2real-refarch-glue-artifacts-')
    if ctx.region == 'us-east-1':
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={'LocationConstraint': ctx.region})

    def _drop() -> None:
        try:
            _empty_bucket(s3, bucket)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response['Error']['Code'] not in ('NoSuchBucket',):
                raise RuntimeError(f'bucket {bucket}: {exc}') from exc

    ctx.on_cleanup(_drop)
    return bucket


def _empty_bucket(s3, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains."""
    try:
        for page in s3.get_paginator('list_object_versions').paginate(Bucket=bucket):
            objects = [{'Key': v['Key'], 'VersionId': v['VersionId']}
                       for v in (page.get('Versions') or []) + (page.get('DeleteMarkers') or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={'Objects': objects})
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return 0
        raise
    return len(_bucket_keys(s3, bucket))


def _bucket_keys(s3, bucket: str) -> list:
    """Every pipeline name, across all pages."""
    keys: list = []
    try:
        for page in s3.get_paginator('list_objects_v2').paginate(Bucket=bucket):
            keys.extend(o['Key'] for o in page.get('Contents') or [])
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return []
        raise
    return sorted(keys)


def _launcher(ctx, iam, lam, glue_role_arn: str) -> str:
    """The scenario's asset's launcher, verbatim apart from the CodeCommit fetch.

    The claim under test is that it calls `start_job_run` and then `put_job_success_result` with no
    `get_job_run` between them, so the two calls that carry the claim are copied exactly.
    """
    source = (
        'import json\n'
        'import os\n'
        '\n'
        'import boto3\n'
        '\n'
        'glue = boto3.client("glue")\n'
        'pipeline = boto3.client("codepipeline")\n'
        '\n'
        '\n'
        'def lambda_handler(event, context):\n'
        '    job = event["CodePipeline.job"]\n'
        '    try:\n'
        '        config = job["data"]["actionConfiguration"]["configuration"]\n'
        '        user_params = json.loads(config["UserParameters"])\n'
        '        glue.start_job_run(JobName=user_params["glue_job_name"])\n'
        '        pipeline.put_job_success_result(jobId=job["id"])\n'
        '    except Exception as e:\n'
        '        pipeline.put_job_failure_result(\n'
        '            jobId=job["id"],\n'
        '            failureDetails={\n'
        '                "type": "JobFailed",\n'
        '                "message": str(e),\n'
        '                "externalExecutionId": context.aws_request_id,\n'
        '            },\n'
        '        )\n'
    )
    role = _role(ctx, iam, 'lambda.amazonaws.com', 'sim2real-refarch-glue-launcher-role-', inline={
        'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['glue:StartJobRun', 'glue:GetJobRun', 'glue:GetJob'],
             'Resource': '*'},
            {'Effect': 'Allow', 'Action': ['codepipeline:PutJobSuccessResult',
                                           'codepipeline:PutJobFailureResult'], 'Resource': '*'},
            {'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': glue_role_arn}]})
    basic = 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
    iam.attach_role_policy(RoleName=role['name'], PolicyArn=basic)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role['name'], PolicyArn=basic))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('index.py', source)
    name = ctx.unique_name('sim2real-refarch-glue-launcher-')

    # A fresh role is not immediately assumable by Lambda and no API reports when it becomes so, so
    # the bounded retry is what makes this correct. CloudFormation hides the same wait.
    _retry_while(ctx, lambda: lam.create_function(FunctionName=name, Runtime='python3.12',
                                                  Role=role['arn'], Handler='index.lambda_handler',
                                                  Timeout=120, Code={'ZipFile': buf.getvalue()}),
                 ('InvalidParameterValueException',), total_s=120.0,
                 description=f'CreateFunction for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client('logs'), f'/aws/lambda/{name}'))
    return name


def _reap_log_group(logs, group: str) -> None:
    """Delete the function's log group in a bounded loop: delete_function does not remove it, and
    a buffered log stream can flush after the delete and recreate the group.
    """
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise RuntimeError(f'could not delete {group}: {exc}') from exc
        time.sleep(2)
        back = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if not any(g['logGroupName'] == group for g in back):
            return
    raise RuntimeError(f'log group {group} kept reappearing after 6 delete rounds')


def _glue_job(ctx, glue, iam, bucket: str) -> dict:
    """The under-privileged worker role and the ETL job the launcher starts.

    The job name is account-and-region global, so it is tokenised.
    """
    account = ctx.client('sts').get_caller_identity()['Account']
    name = ctx.unique_name('sim2real-refarch-glue-job-')
    job_arn = f'arn:aws:glue:{ctx.region}:{account}:job/{name}*'
    role = _role(ctx, iam, 'glue.amazonaws.com', 'sim2real-refarch-glue-worker-', inline={
        'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'],
             'Resource': [job_arn]},
            {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'],
             'Resource': [f'arn:aws:s3:::{bucket}', f'arn:aws:s3:::{bucket}/*']}]})
    # IAM propagation exposes no pollable condition; the bounded retry below is the poll.
    _retry_while(ctx, lambda: glue.create_job(Name=name, Role=role['arn'],
                                              Command={'Name': 'glueetl',
                                                       'ScriptLocation': f's3://{bucket}/etl.py'},
                                              GlueVersion='4.0', NumberOfWorkers=2,
                                              WorkerType='G.1X'),
                 ('InvalidInputException', 'AccessDeniedException'), total_s=120.0,
                 description=f'CreateJob for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))
    return {'name': name, 'role': role}


def _pipeline(ctx, cp, iam, bucket: str, repo: str, launcher: str, glue_job: str,
              glue_role: str) -> dict:
    """The Source -> Deploy pipeline: a CodeCommit source on `main` and a Lambda invoke deploy.

    The source stays CodeCommit because CodePipeline's branch resolution against it is under test.
    """
    role = _role(ctx, iam, 'codepipeline.amazonaws.com', 'sim2real-refarch-glue-pipeline-role-',
                 inline={'Version': '2012-10-17', 'Statement': [
                     {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:GetObjectVersion',
                                                    's3:PutObject', 's3:GetBucketVersioning',
                                                    's3:ListBucket'],
                      'Resource': [f'arn:aws:s3:::{bucket}', f'arn:aws:s3:::{bucket}/*']},
                     {'Effect': 'Allow', 'Action': ['codecommit:GetBranch', 'codecommit:GetCommit',
                                                    'codecommit:UploadArchive',
                                                    'codecommit:GetUploadArchiveStatus',
                                                    'codecommit:CancelUploadArchive'],
                      'Resource': '*'},
                     {'Effect': 'Allow', 'Action': ['lambda:InvokeFunction', 'lambda:ListFunctions'],
                      'Resource': '*'}]})
    user_params = json.dumps({'glue_job_name': glue_job, 'glue_role': glue_role})
    name = ctx.unique_name('sim2real-refarch-glue-pipeline-')
    declaration = {
        'name': name, 'roleArn': role['arn'], 'pipelineType': 'V2',
        'artifactStore': {'type': 'S3', 'location': bucket},
        'stages': [
            {'name': 'Source', 'actions': [{
                'name': 'Source',
                'actionTypeId': {'category': 'Source', 'owner': 'AWS',
                                 'provider': 'CodeCommit', 'version': '1'},
                'configuration': {'RepositoryName': repo, 'BranchName': 'main',
                                  'PollForSourceChanges': 'false'},
                'outputArtifacts': [{'name': 'src'}], 'runOrder': 1}]},
            {'name': 'Deploy', 'actions': [{
                'name': 'Deploy',
                'actionTypeId': {'category': 'Invoke', 'owner': 'AWS',
                                 'provider': 'Lambda', 'version': '1'},
                'configuration': {'FunctionName': launcher, 'UserParameters': user_params},
                'inputArtifacts': [{'name': 'src'}], 'runOrder': 1}]}]}

    # A fresh pipeline role is not immediately assumable and CreatePipeline validates it.
    created = _retry_while(ctx, lambda: cp.create_pipeline(pipeline=declaration),
                           ('InvalidStructureException', 'ValidationException'), total_s=160.0,
                           description=f'CreatePipeline for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: cp.delete_pipeline(name=name))
    return {'name': name, 'role': role, 'created': created, 'user_params': user_params}


def _executions(cp, name: str) -> list:
    """Every execution of the pipeline across all pages, newest first."""
    out: list = []
    if cp.can_paginate('list_pipeline_executions'):
        for page in cp.get_paginator('list_pipeline_executions').paginate(pipelineName=name):
            out.extend(page['pipelineExecutionSummaries'])
    else:
        out = cp.list_pipeline_executions(pipelineName=name)['pipelineExecutionSummaries']
    return out


def _action_executions(cp, name: str) -> list:
    out: list = []
    if cp.can_paginate('list_action_executions'):
        for page in cp.get_paginator('list_action_executions').paginate(pipelineName=name):
            out.extend(page['actionExecutionDetails'])
    else:
        out = cp.list_action_executions(pipelineName=name)['actionExecutionDetails']
    return out

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
