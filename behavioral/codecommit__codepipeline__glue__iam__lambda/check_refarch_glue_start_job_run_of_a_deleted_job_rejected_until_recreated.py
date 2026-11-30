"""refarch-glue-start-job-run-of-a-deleted-job-rejected-until-recreated."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-start-job-run-of-a-deleted-job-rejected-until-recreated"
GROUP = 'rejection'
SERVICES = ['glue', 'iam']

_TERMINAL = ('STOPPED', 'SUCCEEDED', 'FAILED', 'TIMEOUT', 'ERROR', 'EXPIRED')


@tags('axis:rejection', 'cap:c1', 'cap:c4', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """A job name that started a run stops resolving once the job is deleted: GetJob and StartJobRun
    are both refused EntityNotFoundException, a repeat DeleteJob is a quiet no-op, and recreating the
    job makes StartJobRun succeed with a fresh run that the recreated job's history carries, never the deleted job's old run."""
    glue = ctx.client('glue')
    role = _glue_role(ctx)
    name = ctx.unique_name('sim2real-refarch-glue-job-')
    script = f's3://{ctx.unique_name("sim2real-refarch-glue-artifacts-")}/etl.py'

    _create_job(ctx, glue, name, role, script)
    first = _start_run(ctx, glue, name)
    assert first.startswith('jr_'), f'the control returned JobRunId {first!r}, not a jr_ id'
    _stop_and_settle(glue, name, first)

    deleted = glue.delete_job(JobName=name)
    assert deleted['JobName'] == name, f'DeleteJob answered {deleted!r}'
    absent = _error(lambda: glue.get_job(JobName=name))
    assert absent == ('EntityNotFoundException', 'Job not found.'), (
        f'an independent GetJob after the delete: expected the job gone, got {absent!r}'
    )
    got = _error(lambda: glue.start_job_run(JobName=name))
    expected = ('EntityNotFoundException', 'Failed to start job run due to missing metadata.')
    assert got == expected, f'StartJobRun on the deleted job: expected {expected!r}, got {got!r}'
    again = glue.delete_job(JobName=name)
    assert again['JobName'] == name, f'a repeat DeleteJob answered {again!r}, not a quiet no-op'

    _create_job(ctx, glue, name, role, script)
    second = _start_run(ctx, glue, name)
    assert second.startswith('jr_') and second != first, (
        f'StartJobRun on the recreated job returned {second!r}; expected a new jr_ id'
    )
    history = [r['Id'] for r in glue.get_job_runs(JobName=name)['JobRuns']]
    assert second in history, f'GetJobRuns on the recreated job does not list {second!r}: {history!r}'
    assert first not in history, (
        f"GetJobRuns on the recreated job still carries the deleted job's run {first!r}: {history!r}"
    )


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message')
    raise AssertionError(f'the call succeeded and returned {result!r}; it must be refused')


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise

    return run_undo


def _glue_role(ctx) -> str:
    iam = ctx.client('iam')
    name = ctx.unique_name('sim2real-refarch-glue-worker-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), 'NoSuchEntity'))
    return arn


def _create_job(ctx, glue, name: str, role: str, script: str) -> None:
    """A minimal Python shell job; a fresh role is retried, bounded, until Glue can assume it."""
    deadline = time.monotonic() + 120.0
    while True:
        try:
            glue.create_job(Name=name, Role=role, MaxCapacity=0.0625, Timeout=5,
                            Command={'Name': 'pythonshell', 'PythonVersion': '3.9',
                                     'ScriptLocation': script},
                            Tags={'sim2real': CHECK})
            break
        except ClientError as exc:
            if (exc.response['Error']['Code'] != 'InvalidInputException'
                    or time.monotonic() > deadline):
                raise
            time.sleep(5)
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))


_START_RETRY = ('InvalidInputException', 'ConcurrentRunsExceededException')


def _start_run(ctx, glue, name: str) -> str:
    """StartJobRun, retrying only role propagation and a just-freed concurrency slot still settling
    on the service side; the stop is registered at once."""
    deadline = time.monotonic() + 120.0
    while True:
        try:
            run_id = glue.start_job_run(JobName=name)['JobRunId']
            break
        except ClientError as exc:
            if (exc.response['Error']['Code'] not in _START_RETRY
                    or time.monotonic() > deadline):
                raise
            time.sleep(5)
    ctx.on_cleanup(lambda: _stop_and_settle(glue, name, run_id))
    return run_id


def _stop_and_settle(glue, name: str, run_id: str) -> None:
    """Stop the run and wait for a terminal state; a run already finished is not a failure."""
    try:
        state = glue.get_job_run(JobName=name, RunId=run_id)['JobRun']['JobRunState']
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'EntityNotFoundException':
            return
        raise
    if state in _TERMINAL:
        return
    result = glue.batch_stop_job_run(JobName=name, JobRunIds=[run_id])
    for error in result.get('Errors') or []:
        if error.get('ErrorDetail', {}).get('ErrorCode') != 'InvalidStateException':
            raise RuntimeError(f'stopping {run_id} reported {error!r}')
    deadline = time.monotonic() + 300.0
    while glue.get_job_run(JobName=name, RunId=run_id)['JobRun']['JobRunState'] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise RuntimeError(f'run {run_id} did not reach a terminal state in 300s')
        time.sleep(5)


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
