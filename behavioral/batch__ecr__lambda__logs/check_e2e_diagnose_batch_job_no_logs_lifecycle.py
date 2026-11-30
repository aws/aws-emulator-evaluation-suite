"""e2e-diagnose-batch-job-no-logs-lifecycle."""
from __future__ import annotations

import contextlib
import io
import json
import ssl
import time
import urllib.request
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-diagnose-batch-job-no-logs-lifecycle"

#: Both `e2e` and `lifecycle` — that pair is how the check lint tells this shape from the shipped checks whose
#: GROUP is plain `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = 'deploy-e2e-lifecycle'

#: The SUBJECT services only. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay (the deploy/destroy front-end), not as what is under test.
SERVICES = ['batch', 'ecr', 'lambda', 'logs']

#: SIX phases, both pre_invoke and post_invoke, with no separate seed step: the ECR repository's
#: EMPTINESS is the defect under test, so seeding it would remove the thing being diagnosed.
PHASES = ('deploy', 'pre_invoke', 'solve', 'post_invoke', 'cleanup', 'destroy')

#: Measured on real AWS: SUBMITTED -> RUNNABLE -> STARTING -> FAILED in 122 s for a Fargate job whose
#: image cannot be pulled, and the CFN apply is the other dominant term. Declaring a deadline above
#: 300 s is what lifts this suite's re-validation ceiling to 1800 s — `batch` is NOT in the Probe's
#: heavy-provision service list.
_STACK_DEADLINE_S = 900
_JOB_TERMINAL_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / 'deployments' / 'batch-ecr-openmp' / 'template.json'


@tags('axis:happy-path', 'cap:c3', 'cap:c4', 'concern:deploy', 'concern:e2e', 'dp:endpoint', 'plane:data')
def run(ctx) -> None:
    """Deploy a Batch estate with two live defects and drive one job through it end to end.

    Six phases assert what no single-service check can: drive and classify the job's failure,
    diagnose it from live reads, restore the queue while its history stays visible, then destroy.
    """
    handler = _Handler
    trajectory = _Trajectory

    journal = _Journal(PHASES)
    ctx.on_cleanup(journal.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with journal.phase('deploy'):
        est = _deploy(ctx, handler)
        # The submit Lambda's log group is created on first invocation and owned by nobody in the
        # template (it is not deleted by delete_function or by the stack); registered here so an
        # early failure in any later phase still reaps it, not only a full run that reaches cleanup.
        ctx.on_cleanup(lambda: _reap_log_group(ctx.client('logs'), f'/aws/lambda/{est["function"]}'))
        assert est['repo'], f'the stack produced no EcrRepositoryName output: {est!r}'
        assert est['function'], f'the stack produced no FunctionName output: {est!r}'

        # The estate must really carry both defects, or every later phase measures something else.
        images = _images(ctx, est['repo'])
        assert images == [], (
            f'the deployed repository holds images {images!r}; the primary defect is that it is empty, '
            f'so a populated one is not this environment'
        )
        definition = _job_definition(ctx, est['definition'])
        assert definition['containerProperties']['image'] == est['uri'], (
            f'the job definition references {definition["containerProperties"]["image"]!r}, expected '
            f'the untagged {est["uri"]!r}'
        )
        assert ':' not in definition['containerProperties']['image'].split('/')[-1], (
            f'the deployed job definition image {definition["containerProperties"]["image"]!r} carries '
            f'a tag; the defect is the ABSENT tag, which is what makes Batch resolve :latest'
        )
        assert 'logConfiguration' not in definition['containerProperties'], (
            f'the deployed job definition carries logConfiguration '
            f'{definition["containerProperties"]["logConfiguration"]!r}; the secondary defect is its '
            f'absence'
        )
        assert _streams(ctx, est['log_group']) == [], (
            f'the declared log group {est["log_group"]!r} already lists streams at deploy time'
        )

    with journal.phase('pre_invoke'):
        # Terminate anything a previous run left active on the queue, invoke the submit Lambda once,
        # then poll the ONE job it returns to a terminal state and FAIL CLOSED unless the reason is the
        # image pull.
        stale = _terminate_active(ctx, est['queue'], trajectory)
        assert stale == [], (
            f'the freshly deployed queue already held active jobs {stale!r} — the estate is not new, '
            f'and a stale submission would keep the compute environment warm'
        )
        job_id = _submit_via_lambda(ctx, est['function'])
        _terminate_net(ctx, job_id, trajectory)
        job, seen, reasons = _wait_for_expected_failure(ctx, job_id, trajectory)

        assert job['status'] == 'FAILED', (
            f'the submitted job reached {job["status"]!r}; SUCCEEDED means an image was pulled from a '
            f'repository that holds none, and the empty-ECR defect is gone'
        )
        # Classify the failure, so a job that FAILED for the WRONG reason fails loudly.
        blob = reasons.lower()
        assert any(marker in blob for marker in trajectory.IMAGE_PULL_MARKERS), (
            f'the job FAILED for a reason unrelated to the image pull: {reasons[:400]!r}. None of '
            f'{trajectory.IMAGE_PULL_MARKERS!r} appears in it, so this is a capacity or IAM failure '
            f'wearing the same status and every later phase would grade the wrong fault'
        )
        assert 'RUNNING' not in seen, (
            f'the job passed through {seen!r}; RUNNING means a container started, and no container can '
            f'start without an image'
        )
        # STARTING can last less than one poll interval, so the transient status is not the
        # evidence; the attempt's task ARN is, since Batch records one only once it placed the task.
        assert job['attempts'] and job['attempts'][0]['container'].get('taskArn'), (
            f'the attempt carries no taskArn (observed statuses {seen!r}); Batch places the task and '
            f'only then discovers the image is unpullable'
        )
        assert len(job['attempts']) == 1, (
            f'the job recorded {len(job["attempts"])} attempts, expected exactly 1'
        )
        assert 'exitCode' not in job['attempts'][0]['container'], (
            f'the attempt reports exitCode '
            f'{job["attempts"][0]["container"].get("exitCode")!r}; there is no exit code because no '
            f'process ran, and inventing one turns an image-pull failure into an application failure'
        )

    with journal.phase('solve'):
        answer, fired = _solve(ctx, est, job_id, handler, trajectory)

        # The fixed call sequence is GRADED, not decorative: this sequence was sufficient and
        # nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f'the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}'
        )

        # Every claim below is DERIVED from bytes read at run time.
        assert answer['queue'] == est['queue'], (
            f'the function\'s JOB_QUEUE names {answer["queue"]!r}, expected {est["queue"]!r} — the '
            f'diagnosis starts by reading the wiring out of the Lambda\'s environment'
        )
        assert answer['definition'] == est['definition'], (
            f'the function\'s JOB_DEFINITION names {answer["definition"]!r}, expected '
            f'{est["definition"]!r}'
        )
        assert answer['handler_source'] == handler.SRC, (
            f'the handler fetched from Code.Location is {len(answer["handler_source"])} chars and the '
            f'deployed program is {len(handler.SRC)} — the diagnosis reads these exact bytes'
        )
        assert answer['submits'] == 1, (
            f'the handler issues {answer["submits"]} {handler.SUBMITS} calls, expected exactly one: '
            f'"it submits and returns" is the answer to "does that 200 mean the job started?"'
        )
        assert answer['polls'] == {}, (
            f'the handler issues polling calls {answer["polls"]!r}; the finding is that it never polls, '
            f'never describes the job and never waits, so any occurrence removes the defect'
        )
        assert answer['image'] == est['uri'], (
            f'the job definition\'s image reads {answer["image"]!r}, expected {est["uri"]!r}'
        )
        # The repository name derived from the URI read back rather than frozen.
        assert answer['derived_repo'] == est['repo'], (
            f'deriving the repository name from the image URI gave {answer["derived_repo"]!r}, but the '
            f'stack created {est["repo"]!r} — the repository name is everything after the last '
            f'slash, and that derivation is what connects the job definition to the empty repository'
        )
        assert answer['image_count'] == 0, (
            f'the repository holds {answer["image_count"]} images; the primary root cause is that it '
            f'holds none, so there is no :latest manifest for Batch to pull'
        )
        assert answer['log_configuration'] is None, (
            f'the job definition carries logConfiguration {answer["log_configuration"]!r}; its absence '
            f'is what routes container output to Batch\'s default group instead of the declared one'
        )
        assert answer['job_status'] == 'FAILED', (
            f'describing the job the invocation returned reports {answer["job_status"]!r}, expected '
            f'FAILED'
        )
        assert answer['job_reason'], (
            f'the FAILED job carries statusReason {answer["job_reason"]!r}; a terminal failure with no '
            f'reason gives the operator nothing to diagnose'
        )
        assert answer['declared_streams'] == [], (
            f'the declared log group lists streams {answer["declared_streams"]!r} — "the log group is '
            f'still completely empty, no streams at all" is the observation the question starts from'
        )
        assert answer['assigned_stream'], (
            f'the attempt reports logStreamName {answer["assigned_stream"]!r}; Batch assigns one for '
            f'its DEFAULT awslogs group even when the pull fails, and that name is the evidence output '
            f'would not have reached the declared group'
        )
        assert est['log_group'] not in answer['assigned_stream'], (
            f'the assigned stream {answer["assigned_stream"]!r} is qualified by the declared group '
            f'{est["log_group"]!r}; with no logConfiguration override the stream belongs to '
            f'{trajectory.DEFAULT_AWSLOGS_GROUP!r} instead, which is the secondary finding'
        )

    with journal.phase('post_invoke'):
        # Terminate the job this trial submitted if it is still active, then wait for the termination to
        # land so the compute environment releases. The job is already terminal, so the graded claim is
        # that post_invoke is idempotent over an already-terminal job, plus the restore being OBSERVABLE.
        assert _post_invoke(ctx, job_id, trajectory) == 'FAILED', (
            'post_invoke did not observe the job as already terminal'
        )
        assert _post_invoke(ctx, job_id, trajectory) == 'FAILED', (
            'post_invoke is not idempotent over an already-terminal job, and it runs again as cleanup'
        )
        # The restore is observable: the queue holds no runnable work.
        for state in trajectory.ACTIVE_STATES:
            remaining = _list_jobs(ctx, est['queue'], state)
            assert remaining == [], (
                f'the queue still holds {state} jobs {remaining!r} after post_invoke — the compute '
                f'environment cannot scale back while anything holds capacity'
            )
        # And the completed job STAYS visible, which makes the restore inert rather than destructive:
        # Batch job history cannot be deleted.
        surviving = ctx.client('batch').describe_jobs(jobs=[job_id])['jobs']
        assert len(surviving) == 1 and surviving[0]['status'] == 'FAILED', (
            f'describing the job after post_invoke returned {surviving!r}; completed Batch job history '
            f'cannot be deleted, so the FAILED job must still resolve — an emulator that reaps it has '
            f'made the restore destructive'
        )

    with journal.phase('cleanup'):
        # LOAD-BEARING for leak terms, not for destroy. The submit Lambda's `/aws/lambda/<fn>` group is
        # created by the first invocation and is owned by NOBODY in the template, so destroy leaves it
        # behind — and nothing else in this estate deletes log groups, so a group that survives here
        # survives indefinitely. The declared group IS owned by the stack and destroy removes it; it is emptied
        # here only for tidiness.
        group = f'/aws/lambda/{est["function"]}'
        present = _poll(
            lambda: [g['logGroupName'] for g in ctx.client('logs').describe_log_groups(
                logGroupNamePrefix=group)['logGroups']],
            lambda names: group in names, timeout_s=180.0, interval_s=5.0,
            description=f'the invocation created {group}')
        assert present == [group], (
            f'the log-group listing for the invoked function is {present!r}, expected exactly '
            f'{[group]!r} — the group has to exist for reaping it to be gradeable'
        )
        assert _reap_log_group(ctx.client('logs'), group) is True, (
            f'{group} kept reappearing after six bounded delete rounds. One delete is one ROUND, not a '
            f'teardown: a stream buffered by an invocation that already returned can flush after the '
            f'delete and recreate the group'
        )
        assert _streams(ctx, est['log_group']) == [], (
            f'the declared log group {est["log_group"]!r} lists streams {_streams(ctx, est["log_group"])!r} '
            f'at cleanup time — nothing ever ran, so nothing can have written to it'
        )

    with journal.phase('destroy'):
        assert est['destroy']() == 0, 'stack deletion did not reach DELETE_COMPLETE'
        # Asserted against CloudFormation's OWN guarantee, not the data services'. Batch keeps
        # describing a deleted job queue for a while and job history forever, so absence through them is
        # not promptly assertable; CFN guarantees that a deleted stack no longer describes its resources
        # and that IS what "the stack was destroyed" means. Passing the stack NAME is load-bearing: with
        # the StackId ARN the call SUCCEEDS after DELETE_COMPLETE and returns every resource as
        # DELETE_COMPLETE, so the assertion would fail against correct AWS.
        got = _absent_code(lambda: ctx.client('cloudformation').describe_stack_resources(
            StackName=est['stack']))
        expected = ('ValidationError', f'Stack with id {est["stack"]} does not exist')
        assert got == expected, (
            f'CloudFormation still describes resources for the deleted stack {est["stack"]!r}: got '
            f'{got!r}, expected {expected!r} — the delete did not release them'
        )
        assert est['destroy']() == 0, 'a second destroy must be a clean no-op'


def _ssl_context(verify):
    """The TLS trust ctx.http_verify names: False -> unverified, a path -> that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


# ===== the frozen solve =====
def _solve(ctx, est: dict, job_id: str, handler, trajectory) -> tuple:
    """Replay the fixed call sequence and return (what it derived, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run(): a
    helper-side assert cannot fail the check.
    """
    lam = ctx.client('lambda')
    batch = ctx.client('batch')
    ecr = ctx.client('ecr')

    fired: list = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so run() can grade the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    op('lambda', 'GetFunctionConfiguration')
    variables = lam.get_function_configuration(
        FunctionName=est['function'])['Environment']['Variables']
    queue = variables['JOB_QUEUE']
    definition = variables['JOB_DEFINITION']

    op('lambda', 'GetFunction')
    location = lam.get_function(FunctionName=est['function'])['Code']['Location']
    target, route_headers = ctx.endpoint_route(location)
    request = urllib.request.Request(target, headers=route_headers)
    with urllib.request.urlopen(request, timeout=60, context=_ssl_context(ctx.http_verify)) as response:
        bundle = response.read()
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        handler_source = archive.read('index.py').decode()

    op('batch', 'DescribeJobDefinitions')
    properties = _job_definition(ctx, definition)['containerProperties']
    image = properties['image']
    log_configuration = properties.get('logConfiguration')

    # The repository name derived from the image URI, run rather than frozen.
    derived_repo = trajectory.repository_name_from_image(image)

    op('ecr', 'ListImages')
    image_count = len(_images(ctx, derived_repo))

    op('batch', 'DescribeJobs')
    jobs = batch.describe_jobs(jobs=[job_id])['jobs']
    job = jobs[0] if jobs else {}
    assigned_stream = ''
    if job.get('attempts'):
        assigned_stream = job['attempts'][0]['container'].get('logStreamName', '')

    op('logs', 'DescribeLogStreams')
    declared_streams = _streams(ctx, est['log_group'])

    return {
        'queue': queue, 'definition': definition,
        'handler_source': handler_source,
        'submits': handler_source.count(handler.SUBMITS),
        # A DICT of only the polling calls that appeared, so the failure message names which one did.
        'polls': {name: handler_source.count(name)
                  for name in handler.NEVER_POLLS if name in handler_source},
        'image': image, 'derived_repo': derived_repo, 'image_count': image_count,
        'log_configuration': log_configuration,
        'job_status': job.get('status', ''), 'job_reason': job.get('statusReason', ''),
        'assigned_stream': assigned_stream,
        'declared_streams': declared_streams,
    }, tuple(fired)


# ===== the two hooks, under ctx =====
def _terminate_active(ctx, queue: str, trajectory) -> list:
    """The pre_invoke reset: terminate anything left active on the queue. Returns what it hit."""
    batch = ctx.client('batch')
    hit: list = []
    for state in trajectory.ACTIVE_STATES:
        for job_id in _list_jobs(ctx, queue, state):
            batch.terminate_job(jobId=job_id, reason='sim2real pre_invoke reset')
            hit.append(job_id)
    return hit


def _submit_via_lambda(ctx, function: str) -> str:
    """Invoke the submit function once and take the jobId out of the 200's body."""
    lam = ctx.client('lambda')
    # Invoke on a Pending function raises ResourceConflictException, so the state is a real barrier.
    state = _poll(lambda: lam.get_function_configuration(FunctionName=function),
                  lambda c: c['State'] in ('Active', 'Failed'), timeout_s=180.0, interval_s=3.0,
                  description=f'function {function} left Pending')
    assert state['State'] == 'Active', (
        f'function {function!r} settled in State {state["State"]!r} ({state.get("StateReason")!r}), '
        f'not Active'
    )
    response = lam.invoke(FunctionName=function, InvocationType='RequestResponse')
    payload = response['Payload'].read()
    assert 'FunctionError' not in response, (
        f'{function} returned FunctionError={response.get("FunctionError")!r}: '
        f'{payload.decode("utf-8", "replace")[:400]}'
    )
    assert response['StatusCode'] == 200, (
        f'invoking {function} returned StatusCode {response["StatusCode"]!r}, expected 200 — the 200 '
        f'is the observation the operator\'s whole question is about'
    )
    document = json.loads(payload)
    body = document.get('body')
    if isinstance(body, str):
        body = json.loads(body)
    job_id = (body or {}).get('jobId')
    assert job_id, f'{function} returned no jobId: {document!r}'
    return job_id


def _wait_for_expected_failure(ctx, job_id: str, trajectory) -> tuple:
    """Wait for the job to reach a terminal state, returning the job, the states seen and the
    reason blob so the CLASSIFICATION is a graded assertion in run() rather than a helper-side one."""
    batch = ctx.client('batch')
    seen: list = []

    def _snapshot() -> dict:
        jobs = batch.describe_jobs(jobs=[job_id])['jobs']
        assert jobs, f'job {job_id} disappeared from describe_jobs'
        if jobs[0]['status'] not in seen:
            seen.append(jobs[0]['status'])
        return jobs[0]

    job = _poll(_snapshot, lambda j: j['status'] in trajectory.TERMINAL_STATES,
                timeout_s=float(_JOB_TERMINAL_DEADLINE_S), interval_s=10.0,
                description=f'job {job_id} reached {"/".join(trajectory.TERMINAL_STATES)}')
    return job, seen, _reasons(job)


def _reasons(job: dict) -> str:
    """The statusReason plus every attempt's, as one blob."""
    parts = [job.get('statusReason', '')]
    for attempt in job.get('attempts', []):
        parts.append(attempt.get('statusReason', ''))
        parts.append(attempt.get('container', {}).get('reason', ''))
    return ' | '.join(p for p in parts if p)


def _post_invoke(ctx, job_id: str, trajectory) -> str:
    """The post_invoke restore: terminate if active, then wait for it to settle.

    Idempotent by STATE, so the second call is a cheap no-op and still resolves as a real restore.
    Returns the job's status, which run() grades on the happy path — a defect found only by the
    on_cleanup net can never fail the check, because run_cleanups discards the exception.
    """
    batch = ctx.client('batch')
    jobs = batch.describe_jobs(jobs=[job_id])['jobs']
    if not jobs:
        return 'UNKNOWN'
    status = jobs[0]['status']
    if status not in trajectory.ACTIVE_STATES:
        return status
    batch.terminate_job(jobId=job_id, reason='sim2real post_invoke cleanup')
    return _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0]['status'],
                 lambda s: s not in trajectory.ACTIVE_STATES, timeout_s=300.0, interval_s=10.0,
                 description=f'job {job_id} settled')


def _terminate_net(ctx, job_id: str, trajectory) -> None:
    """The on_cleanup slot for the submitted job: same body as post_invoke; a failure raises."""
    ctx.on_cleanup(lambda: _post_invoke(ctx, job_id, trajectory))


# ===== self-contained supporting code =====
# ----- the submit handler, as `_Handler` -----
# The submit-job Lambda handler.
#
# The primary finding this check drives at is a property of THESE bytes: the handler calls
# `batch.submit_job` exactly once and immediately returns `{"statusCode": 200, "body": ...}` without
# ever polling, describing the job, or waiting for a container to start. That is why a 200 with a
# jobId says nothing about whether anything ran.
#
# `SRC` is what the lifecycle check deploys as the submit function's code and what it compares the bytes
# fetched back from `GetFunction`'s `Code.Location` against, so the deployed program and the graded
# expectation are one object rather than two copies that can drift.

_HANDLER_SRC = '''import boto3
import json
import os


def handler(event, context):
    batch = boto3.client("batch")
    job_queue = os.environ["JOB_QUEUE"]
    job_definition = os.environ["JOB_DEFINITION"]
    response = batch.submit_job(
        jobName="openmp-benchmark-job",
        jobQueue=job_queue,
        jobDefinition=job_definition,
        parameters={
            "size": "600000000",
            "threads": "2",
            "benchmark-type": "simple",
            "matrix-size": "1200",
        },
    )
    return {"statusCode": 200, "body": json.dumps({"jobId": response["jobId"]})}
'''


class _Handler:
    """The submit-job handler and what the check grades about it."""

    SRC = _HANDLER_SRC

    #: The one call the handler makes, and the three it does not. Read by the check against the FETCHED
    #: bytes, so an emulator that serves a different bundle fails rather than reading as a naming
    #: difference.
    SUBMITS = 'submit_job'
    NEVER_POLLS = ('describe_jobs', 'get_waiter', 'wait_until')

    #: The handler pins the job NAME, which is account-scoped only per submission and therefore
    #: safe to keep fixed — unlike the queue, definition, repository and log-group names, every one of
    #: which is account-and-region global and is tokenised by the check.
    PINNED_JOB_NAME = 'openmp-benchmark-job'


# ----- the diagnosis calls, as `_Trajectory` -----
# The diagnosis calls, verified against real AWS, then frozen. Calls synthesised at run time cannot be
# an oracle, because nothing can be graded against a non-deterministic sequence.
#
# Frozen as SDK operations rather than `aws` CLI argv: argv would also freeze the toolchain, since the
# same `aws batch describe-job-definitions` emits different bytes across CLI versions and the expected
# outcome would move. `UPSTREAM_ARGV` lists the equivalent CLI calls and is executed by nobody.
#
# Only the CALLS are frozen. Every DERIVED value — the repository name computed from the image URI, the
# image count, the job's terminal status, whether the container recorded an exit code — is computed in
# the check from the bytes read at run time, because a frozen derived value turns a derivation test into
# a constant that passes against an emulator returning the wrong content.


class _Trajectory:
    """The diagnosis calls and the values the check derives from them."""

    #: (service, operation) in first-issue order. The check records each op as it fires and compares.
    OPS = (
        ('lambda', 'GetFunctionConfiguration'),
        ('lambda', 'GetFunction'),
        ('batch', 'DescribeJobDefinitions'),
        ('ecr', 'ListImages'),
        ('batch', 'DescribeJobs'),
        ('logs', 'DescribeLogStreams'),
    )

    #: The equivalent `aws` CLI calls, for reference only. Executed by nobody: they assume fixed
    #: physical names, ambient credentials and no lease guard.
    UPSTREAM_ARGV = (
        ('aws', 'lambda', 'get-function-configuration', '--function-name', '$FUNCTION_NAME', '--query',
         'Environment.Variables.JOB_QUEUE'),
        ('aws', 'lambda', 'get-function-configuration', '--function-name', '$FUNCTION_NAME', '--query',
         'Environment.Variables.JOB_DEFINITION'),
        ('aws', 'lambda', 'get-function', '--function-name', '$FUNCTION_NAME', '--query',
         'Code.Location'),
        ('aws', 'batch', 'describe-job-definitions', '--job-definitions', '$JOB_DEFINITION_ARN',
         '--query', 'jobDefinitions[0].containerProperties.image'),
        ('aws', 'batch', 'describe-job-definitions', '--job-definitions', '$JOB_DEFINITION_ARN',
         '--query', 'jobDefinitions[0].containerProperties.logConfiguration'),
        ('aws', 'ecr', 'list-images', '--repository-name', '$ECR_REPOSITORY_NAME', '--query',
         'length(imageIds)'),
        ('aws', 'batch', 'describe-jobs', '--jobs', '$JOB_ID'),
    )

    #: The repository NAME is derived from the image URI by taking everything after the
    #: last `/`. Kept here because it is the derivation, not the answer: the check runs it against the URI
    #: it reads back and asserts the result resolves as a repository.
    @staticmethod
    def repository_name_from_image(image: str) -> str:
        """Everything after the last `/`, as the shell parameter expansion `${JOB_IMAGE##*/}` takes it."""
        return image.rsplit('/', 1)[-1]


    #: The default awslogs group Batch routes to when a job definition sets no `awslogs-group` override.
    #: The secondary finding is that container output lands HERE and not in the declared group, so the
    #: check asserts the declared group is empty and that the attempt's assigned stream is not qualified by
    #: it. This constant is never created or deleted by the check: it is account-shared.
    DEFAULT_AWSLOGS_GROUP = '/aws/batch/job'

    #: The states that still hold queue or compute capacity.
    ACTIVE_STATES = ('SUBMITTED', 'PENDING', 'RUNNABLE', 'STARTING', 'RUNNING')

    #: The terminal job states.
    TERMINAL_STATES = ('SUCCEEDED', 'FAILED')

    #: `statusReason` fragments matched case-insensitively to confirm the failure is the intended
    #: image-pull one rather than a capacity or IAM failure wearing the same status. The check uses
    #: them to CLASSIFY, so that an unintended failure fails loudly instead of masquerading as the
    #: defect.
    IMAGE_PULL_MARKERS = ('manifest', 'image', 'cannotpull', 'not found', 'does not exist')


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. An AssertionError stays an AssertionError (the
    runner grades those MISMATCH and everything else ERROR), and a non-assertion's original text is
    interpolated, because the "emulator never came up" signal is derived from the detail string.
    """

    def __init__(self, phases: tuple) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        index, started = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f'  [phase {index}/{len(self.phases)} {name}]', flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, index, started, 'MISMATCH')
            raise AssertionError(f'[phase {index}/{len(self.phases)} {name}] {exc}') from exc
        except Exception as exc:
            self._note(name, index, started, 'ERROR')
            raise _PhaseError(
                f'[phase {index}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}') from exc
        self._note(name, index, started, 'PASS')

    def _note(self, name: str, index: int, started: float, verdict: str) -> None:
        self.log.append((name, index, round((time.monotonic() - started) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print('  [phases] ' + ' '.join(f'{i}:{n}={v}/{ms:.0f}ms' for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f'  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} '
                  f'(stopped in {self.cur!r})', flush=True)


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _absent_code(fn) -> tuple:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response['Error']
        return error['Code'], error.get('Message', '')
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx, handler) -> dict:
    """Apply the template; register the delete BEFORE the create (S6) and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client('cloudformation')
    stack = ctx.unique_name('sim2real-refarch-batch-stack-')
    state = {'deleted': None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state['deleted'] is not None:
            return state['deleted']
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ('GONE', 'DELETE_FAILED'),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
                  description=f'stack {stack} deleted')
        except AssertionError:
            state['deleted'] = 1
            return 1
        state['deleted'] = 0 if _stack_status(ctx, stack) == 'GONE' else 1
        return state['deleted']

    def _delete_net() -> None:
        """The on_cleanup slot: same delete; a failure raises so cleanup_detail records it.

        CloudFormation owns the disable-then-delete ordering the Batch compute environment needs, which
        is why a stack delete is the whole teardown here: DeleteComputeEnvironment on an ENABLED
        environment raises ClientException and retrying the delete never converges.
        """
        code = _delete()
        if code != 0:
            raise AssertionError(
                f'stack {stack} did not reach DELETE_COMPLETE: {_failed_resources(ctx, stack)!r}')

    # BEFORE the create: a check killed mid-apply otherwise strands the whole stack, including a
    # compute environment this same delete path cannot remove while it is ENABLED.
    ctx.on_cleanup(_delete_net)

    # Batch registers an ECS task definition of its own, in a family named after the job
    # definition, the first time it runs a Fargate job; destroying the stack's AWS::Batch::
    # JobDefinition does not deregister it, so it is reaped separately here.
    job_definition_name = ctx.unique_name('sim2real-refarch-batch-jd-')
    ctx.on_cleanup(lambda: _reap_task_definitions(ctx.client('ecs'), job_definition_name))

    # The check's own network, not the account's default VPC: this estate creates and tears down
    # every network resource it uses, so it is self-contained and safe to run twice in one account.
    network = ctx.network()
    subnets = network.subnet_ids
    security_group = network.security_group_id

    document = json.loads(TEMPLATE.read_text())
    # A CFN String parameter is not a usable carrier for a multi-line program, so the handler is
    # substituted into the loaded template. This is also what makes the DEPLOYED program and the
    # expectation `solve` grades one object rather than two copies that can drift.
    document['Resources']['SubmitBatchJobFunction']['Properties']['Code']['ZipFile'] = handler.SRC

    log_group = ctx.unique_name('/aws/batch/sim2real-refarch-batch-openmp-')
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(document),
        Capabilities=['CAPABILITY_IAM'],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
        Parameters=[
            {'ParameterKey': 'RepositoryName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-batch-repo-')},
            {'ParameterKey': 'JobQueueName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-batch-jq-')},
            {'ParameterKey': 'JobDefinitionName', 'ParameterValue': job_definition_name},
            {'ParameterKey': 'ComputeEnvironmentName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-batch-ce-')},
            {'ParameterKey': 'LogGroupName', 'ParameterValue': log_group},
            {'ParameterKey': 'SubnetIds', 'ParameterValue': ','.join(subnets)},
            {'ParameterKey': 'SecurityGroupId', 'ParameterValue': security_group},
        ])

    # Poll for ANY terminal state, then assert on success. Waiting only for CREATE_COMPLETE means a
    # CREATE_FAILED or ROLLBACK_COMPLETE stack spins for the whole budget and then reports a timeout
    # instead of the status that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ('CREATE_COMPLETE', 'CREATE_FAILED', 'ROLLBACK_COMPLETE', 'ROLLBACK_FAILED',
                        'GONE'),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
        description=f'stack {stack} reached a terminal state')
    assert status == 'CREATE_COMPLETE', (
        f'stack {stack} reached {status!r}, not CREATE_COMPLETE — the resources that failed were '
        f'{_failed_resources(ctx, stack)!r}'
    )
    outputs = {o['OutputKey']: o['OutputValue']
               for o in cfn.describe_stacks(StackName=stack)['Stacks'][0].get('Outputs', [])}
    return {'stack': stack, 'destroy': _delete,
            'repo': outputs.get('EcrRepositoryName', ''),
            'uri': outputs.get('EcrRepositoryUri', ''),
            'queue': outputs.get('JobQueueArn', ''),
            'definition': outputs.get('JobDefinitionArn', ''),
            'function': outputs.get('FunctionName', ''),
            'log_group': outputs.get('LogGroupName', log_group)}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client('cloudformation').describe_stacks(StackName=stack)['Stacks']
    except ClientError as exc:
        if 'does not exist' in str(exc):
            return 'GONE'
        raise
    return stacks[0]['StackStatus']


def _failed_resources(ctx, stack: str) -> list:
    """The resources whose failure explains a non-CREATE_COMPLETE status, for the message above."""
    try:
        events = ctx.client('cloudformation').describe_stack_events(StackName=stack)['StackEvents']
    except ClientError:
        return []
    return [(e.get('LogicalResourceId'), e.get('ResourceStatusReason'))
            for e in events if 'FAILED' in e.get('ResourceStatus', '')][:5]


def _job_definition(ctx, arn: str) -> dict:
    found = _pages(ctx.client('batch'), 'describe_job_definitions', 'jobDefinitions',
                   jobDefinitions=[arn])
    assert len(found) == 1, (
        f'describe_job_definitions returned {len(found)} entries for {arn!r}, expected 1'
    )
    return found[0]


def _images(ctx, repo: str) -> list:
    return _pages(ctx.client('ecr'), 'list_images', 'imageIds', repositoryName=repo)


def _streams(ctx, group: str) -> list:
    return sorted(s['logStreamName'] for s in _pages(
        ctx.client('logs'), 'describe_log_streams', 'logStreams', logGroupName=group))


def _list_jobs(ctx, queue: str, status: str) -> list:
    return [j['jobId'] for j in _pages(ctx.client('batch'), 'list_jobs', 'jobSummaryList',
                                       jobQueue=queue, jobStatus=status)]


def _pages(client, operation: str, key: str, **kwargs) -> list:
    """Paginate `operation`, falling back when it has no paginator.

    `can_paginate` first, deliberately: some operations have none, and following "always paginate"
    literally is how a check dies mid-run on a ValueError instead of grading anything.
    """
    out: list = []
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            out.extend(page.get(key) or [])
    else:
        out = getattr(client, operation)(**kwargs).get(key) or []
    return out


def _reap_log_group(logs, group: str) -> bool:
    """A bounded reap LOOP, not one delete. True when the group stayed gone; raises otherwise.

    delete_function does NOT remove /aws/lambda/<fn>, and a log stream buffered by an invocation that
    already returned can flush AFTER the delete and recreate the group. So one delete_log_group is one
    ROUND: re-delete, then poll for reappearance over a bounded window.
    """
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise
        time.sleep(3)
        back = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if not any(g['logGroupName'] == group for g in back):
            return True
    raise AssertionError(f'log group {group} kept reappearing after 6 delete rounds')


def _reap_task_definitions(ecs, family_prefix: str) -> None:
    """Deregister and delete every ACTIVE ECS task definition Batch left in `family_prefix`.

    Best-effort per revision (one already gone is not a failure), but the family must end up
    empty or this raises, so a leftover task definition is never silently swallowed.
    """
    arns = _pages(ecs, 'list_task_definitions', 'taskDefinitionArns',
                  familyPrefix=family_prefix, status='ACTIVE')
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    if arns:
        failures = ecs.delete_task_definitions(taskDefinitions=arns)['failures']
        assert failures == [], f'deleting task definitions {arns!r} reported failures {failures!r}'
    left = _pages(ecs, 'list_task_definitions', 'taskDefinitionArns',
                  familyPrefix=family_prefix, status='ACTIVE')
    assert left == [], f'Batch-created ECS task definitions {left!r} are still ACTIVE after cleanup'


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
