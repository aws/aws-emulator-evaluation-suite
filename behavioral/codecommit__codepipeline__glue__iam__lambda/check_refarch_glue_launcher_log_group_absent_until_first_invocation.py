"""refarch-glue-launcher-log-group-absent-until-first-invocation."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-launcher-log-group-absent-until-first-invocation"
GROUP = 'environment-fidelity'
SERVICES = ['lambda', 'logs']


@tags('axis:happy-path', 'cap:c3', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """GetFunctionConfiguration reports LoggingConfig.LogGroup from the moment the function is
    created, but DescribeLogGroups shows no such group until the function is actually invoked;
    the group then appears holding exactly one stream for that one invocation.
    """
    iam = ctx.client('iam')
    lam = ctx.client('lambda')
    logs = ctx.client('logs')

    role = _launcher_role(ctx, iam)
    source = (
        'def lambda_handler(event, context):\n'
        '    print("sim2real launcher probe")\n'
        '    return {"ok": True}\n'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('index.py', source)
    name = ctx.unique_name('sim2real-refarch-glue-launcher-')
    group = f'/aws/lambda/{name}'

    # A fresh role is not immediately assumable by Lambda and no API reports when it becomes so, so the
    # bounded retry is what makes this correct. CloudFormation hides the same wait.
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        try:
            lam.create_function(FunctionName=name, Runtime='python3.12', Role=role,
                                Handler='index.lambda_handler', Timeout=60,
                                Code={'ZipFile': buf.getvalue()},
                                Tags={'sim2real': CHECK})
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'InvalidParameterValueException':
                raise
            time.sleep(2)
    else:
        raise AssertionError(f'{name!r} never became creatable: the role stayed unassumable')
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    # View one: the function's own configuration names the group.
    configuration = lam.get_function_configuration(FunctionName=name)
    assert configuration.get('LoggingConfig', {}).get('LogGroup') == group, (
        f'the function reports LoggingConfig {configuration.get("LoggingConfig")!r}, expected '
        f'LogGroup {group!r}. This is the name the operator greps for, so an omitted LoggingConfig '
        f'removes the declared half of the contradiction'
    )
    assert configuration['LoggingConfig']['LogFormat'] == 'Text', (
        f'LogFormat came back {configuration["LoggingConfig"]["LogFormat"]!r}, expected the applied '
        f'default Text'
    )

    # View two: no such group exists.
    assert _groups(logs, group) == [], (
        f'the log-group listing for {group!r} is {_groups(logs, group)!r} before any invocation, '
        f'expected none. A group created at CreateFunction time makes "no log group for the launcher" '
        f'unobservable, and that absence is how the operator confirms the Deploy action never fired'
    )
    # And nothing is readable through it, with the exact code and message for the absence rather than
    # an empty list.
    got = _error(lambda: logs.describe_log_streams(logGroupName=group))
    assert got == ('ResourceNotFoundException', 'The specified log group does not exist.'), (
        f'DescribeLogStreams on the not-yet-created group raised {got!r}, expected '
        f"('ResourceNotFoundException', 'The specified log group does not exist.') — an empty list "
        f'here would say the group exists and is empty, which is a different fact about a different '
        f'estate'
    )

    # The differential barrier: one invocation, and the group must appear.
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                  lambda c: c['State'] in ('Active', 'Failed'), timeout_s=180.0, interval_s=3.0,
                  description=f'function {name} left Pending')
    assert state['State'] == 'Active', (
        f'the function settled in State {state["State"]!r} ({state.get("StateReason")!r}), not Active. '
        f'Invoke on a Pending function raises ResourceConflictException, so this is a real barrier'
    )
    response = lam.invoke(FunctionName=name, InvocationType='RequestResponse')
    assert 'FunctionError' not in response, (
        f'the probe invocation reported FunctionError {response["FunctionError"]!r}: '
        f'{response["Payload"].read().decode("utf-8", "replace")[:300]}. Invoke returns HTTP 200 for a '
        f'handler that raised, so FunctionError is the only thing that distinguishes them'
    )
    appeared = _poll(lambda: _groups(logs, group), lambda names: names == [group],
                     timeout_s=180.0, interval_s=3.0,
                     description=f'{group} appeared after the first invocation')
    assert appeared == [group], (
        f'the log-group listing is {appeared!r} after one invocation, expected exactly {[group]!r}. If '
        f'the group never appears, the absence asserted above proves nothing about a function that has '
        f'not run — it proves DescribeLogGroups is broken'
    )
    streams = _poll(lambda: _streams(logs, group), lambda names: len(names) == 1,
                    timeout_s=180.0, interval_s=3.0,
                    description=f'{group} lists exactly one stream for the one invocation')
    assert len(streams) == 1, (
        f'{group} lists {streams!r} after exactly one invocation, expected exactly one stream. The '
        f'group appearing with NO stream would mean it was created by something other than the '
        f'invocation, and more than one would mean the group is not this function\'s alone'
    )
    assert streams[0].count('/') == 3, (
        f'the stream is named {streams[0]!r}; a Lambda log stream is YYYY/MM/DD/[<version>]<id>, so it '
        f'carries exactly three slashes, and the shape is what tells an operator which invocation and '
        f'which function version wrote it'
    )
    assert '[$LATEST]' in streams[0], (
        f'the stream is named {streams[0]!r} and does not name the $LATEST version. The launcher is '
        f'unpublished, so every invocation runs $LATEST and the stream must say so — a stream naming a '
        f'numbered version would mean a different function ran'
    )
    assert streams[0].startswith(_utc_date_prefix()), (
        f'the stream is named {streams[0]!r}, which does not start with today\'s UTC date '
        f'{_utc_date_prefix()!r} — the date segment is derived from when the invocation ran'
    )

    # The reap loop is graded on the happy path: a defect found only by the on_cleanup net can never
    # fail the check, because run_cleanups discards the exception.
    assert _reap_log_group(logs, group) is True, (
        f'{group} kept reappearing after six bounded delete rounds. One delete_log_group is one ROUND, '
        f'not a teardown: a stream buffered by an invocation that already returned can flush after the '
        f'delete and recreate the group'
    )


def _utc_date_prefix() -> str:
    """`YYYY/MM/DD/`, the first three segments of a Lambda log-stream name, in UTC."""
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y/%m/%d/')


def _groups(logs, prefix: str) -> list:
    """PAGINATED, and exact-matched: a prefix search over a shared account returns siblings too."""
    out: list = []
    if logs.can_paginate('describe_log_groups'):
        for page in logs.get_paginator('describe_log_groups').paginate(
                logGroupNamePrefix=prefix):
            out.extend(g['logGroupName'] for g in page['logGroups'])
    else:
        out = [g['logGroupName'] for g in logs.describe_log_groups(
            logGroupNamePrefix=prefix)['logGroups']]
    return sorted(g for g in out if g == prefix)


def _streams(logs, group: str) -> list:
    out: list = []
    try:
        if logs.can_paginate('describe_log_streams'):
            for page in logs.get_paginator('describe_log_streams').paginate(logGroupName=group):
                out.extend(s['logStreamName'] for s in page['logStreams'])
        else:
            out = [s['logStreamName'] for s in
                   logs.describe_log_streams(logGroupName=group)['logStreams']]
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'ResourceNotFoundException':
            return []
        raise
    return sorted(out)


def _reap_log_group(logs, group: str) -> bool:
    """A bounded reap LOOP, not one delete. True when the group stayed gone; RAISES on a failed
    delete or if it keeps reappearing, rather than letting a leak pass as clean."""
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise
        time.sleep(3)
        if not _groups(logs, group):
            return True
    raise AssertionError(f'{group} kept reappearing after six bounded delete rounds')


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _error(fn) -> tuple:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


def _launcher_role(ctx, iam) -> str:
    name = ctx.unique_name('sim2real-refarch-glue-launcher-role-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'lambda.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    policy = 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy))
    return arn


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
