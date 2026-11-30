"""refarch-glue-deploy-reports-success-before-the-glue-run-finishes."""
from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-deploy-reports-success-before-the-glue-run-finishes"
GROUP = 'e2e'
SERVICES = ['codepipeline', 'codecommit', 'glue', 'lambda']

# Generous rather than typical: a Glue run's start latency has a long upper tail.
_PIPELINE_DEPLOY_DEADLINE_S = 900


@tags('axis:happy-path', 'cap:c3', 'cap:c4', 'concern:e2e', 'plane:control')
def run(ctx) -> None:
    """Deploy reports Succeeded before the Glue run it started completes, so green is not ETL green.
    The launcher calls start_job_run then put_job_success_result with no get_job_run in between.
    The run's own outcome is not asserted: a no-I/O Glue job succeeds even without logs permissions.
    """
    cc = ctx.client('codecommit')
    cp = ctx.client('codepipeline')
    glue = ctx.client('glue')
    iam = ctx.client('iam')
    lam = ctx.client('lambda')
    s3 = ctx.client('s3')

    repo = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=repo)
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    bucket = _artifact_bucket(ctx)
    # The ETL script the launcher's job points at. Deliberately trivial: the claim is about the
    # pipeline reporting success before the run resolves, not about what the script computes.
    s3.put_object(Bucket=bucket, Key='etl.py', Body=b'print("sim2real etl")\n')
    job = _glue_job(ctx, glue, iam, bucket)
    launcher = _launcher(ctx, iam, lam, job['role']['arn'])
    state = _poll(lambda: lam.get_function_configuration(FunctionName=launcher),
                  lambda c: c['State'] in ('Active', 'Failed'), timeout_s=180.0, interval_s=3.0,
                  description=f'launcher {launcher} left Pending')
    assert state['State'] == 'Active', (
        f'the launcher settled in State {state["State"]!r} ({state.get("StateReason")!r}), not Active'
    )
    pipe = _pipeline(ctx, cp, iam, bucket, repo, launcher, job['name'], job['role']['name'])

    # Seed the branch the Source action names; until this commit exists the pipeline cannot start.
    commit = cc.put_file(repositoryName=repo, branchName='main', filePath='etl.py',
                         fileContent=b'print("sim2real etl")\n', commitMessage='seed')
    assert cc.list_branches(repositoryName=repo)['branches'] == ['main'], (
        'the seeding commit did not create main, so Source cannot resolve and this cell has no window'
    )
    cp.start_pipeline_execution(name=pipe['name'])

    deploy = _poll(
        lambda: [a for a in _action_executions(cp, pipe['name'])
                 if a['stageName'] == 'Deploy' and a['status'] in ('Succeeded', 'Failed')],
        lambda x: bool(x), timeout_s=float(_PIPELINE_DEPLOY_DEADLINE_S), interval_s=5.0,
        description='the Deploy action reached a terminal status')[0]

    source = [a for a in _action_executions(cp, pipe['name'])
              if a['stageName'] == 'Source' and a['pipelineExecutionId'] ==
              deploy['pipelineExecutionId']][0]
    assert source['status'] == 'Succeeded', (
        f'the Source action of the seeded execution reports {source["status"]!r}, expected Succeeded — '
        f'without a resolved source the Deploy action never fires and this cell measures nothing'
    )
    assert source['output']['executionResult']['externalExecutionId'] == commit['commitId'], (
        f'Source resolved revision '
        f'{source["output"]["executionResult"]["externalExecutionId"]!r}, expected the seeded commit '
        f'{commit["commitId"]!r}'
    )

    assert deploy['status'] == 'Succeeded', (
        f'the Deploy action reports {deploy["status"]!r}, expected Succeeded. The finding is that this '
        f'stage reports success unconditionally, so a Failed Deploy here means the launcher DID relay '
        f'the Glue outcome and the operator would have seen the problem in the pipeline'
    )
    assert deploy['output']['executionResult']['externalExecutionId'] == launcher, (
        f'the Deploy action reports externalExecutionId '
        f'{deploy["output"]["executionResult"]["externalExecutionId"]!r}, expected the launcher '
        f'function name {launcher!r} — the action is a Lambda invoke and that is its external handle'
    )

    runs = _poll(lambda: _job_runs(glue, job['name']),
                 lambda x: bool(x) and x[0]['JobRunState'] in ('SUCCEEDED', 'FAILED', 'STOPPED',
                                                               'TIMEOUT', 'ERROR'),
                 timeout_s=float(_PIPELINE_DEPLOY_DEADLINE_S), interval_s=10.0,
                 description=f'the Glue job run started by {launcher} reached a terminal state')
    assert len(runs) == 1, (
        f'the Glue job has {len(runs)} runs, expected exactly 1 — the launcher calls start_job_run '
        f'once per Deploy action'
    )
    run_record = runs[0]
    assert run_record['JobRunState'] in ('SUCCEEDED', 'FAILED', 'STOPPED', 'TIMEOUT', 'ERROR'), (
        f'the Glue run reported JobRunState {run_record["JobRunState"]!r}, which is not a terminal '
        f'state; the poll should not have returned'
    )
    assert 'CompletedOn' in run_record and 'StartedOn' in run_record, (
        f'the terminal Glue run reports {sorted(run_record)!r}; both StartedOn and CompletedOn are owed '
        f'on a finished run, and they are the two clocks the ordering claim below is made against'
    )
    assert run_record['LogGroupName'] == '/aws-glue/jobs', (
        f'the run reports LogGroupName {run_record["LogGroupName"]!r}, expected /aws-glue/jobs — the '
        f'group a Glue run writes to is Glue\'s own default, not one the stack declared, and it is '
        f'account-shared'
    )
    assert run_record['Id'].startswith('jr_'), (
        f'the run reports Id {run_record["Id"]!r}; a Glue job-run id is prefixed jr_, and it is the '
        f'only handle the launcher would have had to poll with had it polled'
    )

    # The stage said Succeeded BEFORE the run it started resolved. Not a race: both timestamps are
    # recorded server-side and only their order is asserted.
    assert deploy['lastUpdateTime'] < run_record['CompletedOn'], (
        f'the Deploy action completed at {deploy["lastUpdateTime"]!r} and the Glue run it started '
        f'completed at {run_record["CompletedOn"]!r}. The action must complete FIRST: that ordering IS '
        f'the fire-and-forget defect, and an implementation that waits reverses it'
    )
    assert run_record['StartedOn'] >= source['lastUpdateTime'], (
        f'the Glue run started at {run_record["StartedOn"]!r}, before Source finished at '
        f'{source["lastUpdateTime"]!r} — the run is caused by the Deploy action, so it cannot precede '
        f'the source resolution that fed it'
    )

    execution = [e for e in _executions(cp, pipe['name'])
                 if e['pipelineExecutionId'] == deploy['pipelineExecutionId']][0]
    assert execution['status'] == 'Succeeded', (
        f'the seeded pipeline execution reports {execution["status"]!r}, expected Succeeded — the whole '
        f'point is that a green pipeline is compatible with a failed ETL run'
    )


def _job_runs(glue, name: str) -> list:
    """Every run of the job across all pages, newest first."""
    out: list = []
    if glue.can_paginate('get_job_runs'):
        for page in glue.get_paginator('get_job_runs').paginate(JobName=name):
            out.extend(page['JobRuns'])
    else:
        out = glue.get_job_runs(JobName=name)['JobRuns']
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
    """The pipeline artifact store; emptied explicitly on cleanup, else the bucket delete fails."""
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
    """Every object key in the bucket across all pages, sorted."""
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
    """The launcher Lambda: `start_job_run` then `put_job_success_result`, with no `get_job_run`."""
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
    """Delete a log group in a bounded loop.

    delete_function does not remove /aws/lambda/<fn>, and a buffered stream can flush after the
    delete and recreate the group.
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

    Job names are unique per account and Region, so the name is tokenised.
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
    """The Source -> Deploy pipeline: a CodeCommit source on `main` and a Lambda invoke deploy."""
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
