"""refarch-glue-pipeline-declaration-survives-update-and-bumps-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-pipeline-declaration-survives-update-and-bumps-version"
GROUP = 'environment-fidelity'
SERVICES = ['codepipeline', 'codecommit', 'glue']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """UpdatePipeline diffs the submitted declaration against the stored one and versions only real
    edits: an unmodified resubmission leaves `version` and every stage untouched, a genuine edit to
    `BranchName` advances it by exactly one, and `UserParameters` round-trips unchanged throughout.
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

    first = cp.get_pipeline(name=pipe['name'])['pipeline']
    assert first['version'] == 1, f'the created pipeline is at version {first["version"]!r}, expected 1'

    # Route one: submit exactly what was read, unmodified.
    updated = _update_pipeline(cp, first)['pipeline']
    assert updated['version'] == 1, (
        f'an unmodified re-submission produced version {updated["version"]!r}, expected it to stay 1. '
        f'Measured on real AWS: UpdatePipeline DIFFS the submitted declaration against the stored one '
        f'and versions only real changes, so a no-op write is accepted without advancing anything. An '
        f'emulator that increments per accepted call tells an operator their fix landed when nothing '
        f'changed'
    )
    assert updated['stages'] == first['stages'], (
        f'the unmodified re-submission changed the stages. Before: {first["stages"]!r}. After: '
        f'{updated["stages"]!r}'
    )
    assert updated['artifactStore'] == first['artifactStore'], (
        f'the unmodified re-submission changed artifactStore from {first["artifactStore"]!r} to '
        f'{updated["artifactStore"]!r}'
    )
    assert cp.get_pipeline(name=pipe['name'])['pipeline']['version'] == 1, (
        f'GetPipeline reports version '
        f'{cp.get_pipeline(name=pipe["name"])["pipeline"]["version"]!r} after a no-op update, expected '
        f'1 — the version UpdatePipeline returned must be the version a later read sees'
    )
    deploy_params = [s for s in updated['stages'] if s['name'] == 'Deploy'][0][
        'actions'][0]['configuration']['UserParameters']
    assert deploy_params == pipe['user_params'], (
        f'the round trip reserialised UserParameters to {deploy_params!r}, expected the original '
        f'{pipe["user_params"]!r} — the launcher parses these exact bytes'
    )

    # Route two: change exactly one field, the branch the diagnosis is about.
    edited = json.loads(json.dumps(updated))
    for stage in edited['stages']:
        if stage['name'] == 'Source':
            stage['actions'][0]['configuration']['BranchName'] = 'develop'
    third = _update_pipeline(cp, edited)['pipeline']
    assert third['version'] == 2, (
        f'the edited submission produced version {third["version"]!r}, expected 2 — exactly one real '
        f'change has been made, and it is the only write that may advance the version'
    )
    source = [s for s in third['stages'] if s['name'] == 'Source'][0]['actions'][0]
    assert source['configuration']['BranchName'] == 'develop', (
        f'the Source action still names branch {source["configuration"]["BranchName"]!r}, expected the '
        f'edited develop — an accepted UpdatePipeline that does not apply the edit is the worst '
        f'possible outcome for an operator shipping a fix'
    )
    assert source['configuration']['RepositoryName'] == repo, (
        f'editing the branch also changed the repository to '
        f'{source["configuration"]["RepositoryName"]!r}, expected {repo!r} — one field means one field'
    )
    deploy_after = [s for s in third['stages'] if s['name'] == 'Deploy'][0]['actions'][0]
    assert deploy_after['configuration']['UserParameters'] == pipe['user_params'], (
        f'editing the Source branch changed the Deploy UserParameters to '
        f'{deploy_after["configuration"]["UserParameters"]!r}'
    )

    # And a no-op write AFTER the edit still does not advance it, so the diffing behaviour is a
    # property of the comparison and not of the pipeline being brand new.
    fourth = _update_pipeline(cp, third)['pipeline']
    assert fourth['version'] == 2, (
        f'a no-op re-submission after the edit produced version {fourth["version"]!r}, expected it to '
        f'stay 2 — three accepted UpdatePipeline calls have now produced exactly one version bump'
    )

    read_back = cp.get_pipeline(name=pipe['name'])
    assert read_back['pipeline']['version'] == 2, (
        f'GetPipeline reports version {read_back["pipeline"]["version"]!r} after three accepted '
        f'writes of which one changed something, expected 2'
    )
    assert read_back['metadata']['pipelineArn'].endswith(pipe['name']), (
        f'the pipeline metadata reports ARN {read_back["metadata"]["pipelineArn"]!r}, which must name '
        f'{pipe["name"]!r}'
    )


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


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
    # us-east-1 is the one region where S3 CreateBucket forbids an explicit LocationConstraint;
    # every other region requires it. Region-pinned by the S3 API itself, not a choice made here.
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
    """PAGINATED: the account is shared, so page one is not the answer."""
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
    """The deploy-stage launcher Lambda; it does no CodeCommit fetch.

    The claim under test is that it calls `start_job_run` and then `put_job_success_result` with no
    `get_job_run` between them, so the two calls that carry the claim are spelled out exactly.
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
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        try:
            lam.create_function(FunctionName=name, Runtime='python3.12', Role=role['arn'],
                                Handler='index.lambda_handler', Timeout=120,
                                Code={'ZipFile': buf.getvalue()})
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'InvalidParameterValueException':
                raise
            time.sleep(2)
    else:
        raise AssertionError(f'{name!r} never became creatable: the role stayed unassumable')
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
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        try:
            glue.create_job(Name=name, Role=role['arn'],
                            Command={'Name': 'glueetl',
                                     'ScriptLocation': f's3://{bucket}/etl.py'},
                            GlueVersion='4.0', NumberOfWorkers=2, WorkerType='G.1X')
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] not in ('InvalidInputException',
                                                     'AccessDeniedException'):
                raise
            time.sleep(2)
    else:
        raise AssertionError(f'CreateJob for {name!r} never succeeded; the role stayed unassumable')
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))
    return {'name': name, 'role': role}


def _pipeline(ctx, cp, iam, bucket: str, repo: str, launcher: str, glue_job: str,
              glue_role: str) -> dict:
    """The Source -> Deploy pipeline: a CodeCommit source on `main` and a Lambda invoke deploy.

    CodeCommit is closed to new customers but is VERIFIED AVAILABLE in this account — CreateRepository
    succeeds — so the source action is CodeCommit rather than an S3 substitute. That matters:
    the failure under test is CodePipeline's own branch resolution against CodeCommit, which an S3
    source cannot produce at all.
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
    created = None
    deadline = time.monotonic() + 160.0
    while time.monotonic() < deadline:
        try:
            created = cp.create_pipeline(pipeline=declaration)
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] not in ('InvalidStructureException',
                                                     'ValidationException'):
                raise
            time.sleep(2)
    assert created is not None, f'CreatePipeline for {name!r} never succeeded'
    ctx.on_cleanup(lambda: cp.delete_pipeline(name=name))
    return {'name': name, 'role': role, 'created': created, 'user_params': user_params}


def _update_pipeline(cp, declaration: dict) -> dict:
    """UpdatePipeline re-validates that CodePipeline can assume the role, and a role that just
    passed CreatePipeline can still fail that on another IAM endpoint. Bounded retry on exactly
    that refusal; anything else raises."""
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        try:
            return cp.update_pipeline(pipeline=declaration)
        except ClientError as exc:
            err = exc.response['Error']
            if err['Code'] != 'InvalidStructureException' or 'AssumeRole' not in err.get('Message', ''):
                raise
            time.sleep(2)
    return cp.update_pipeline(pipeline=declaration)


def _executions(cp, name: str) -> list:
    """PAGINATED, newest first: the account is shared, so page one is not the answer."""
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
