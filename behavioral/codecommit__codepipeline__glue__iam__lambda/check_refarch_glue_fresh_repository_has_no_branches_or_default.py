"""refarch-glue-fresh-repository-has-no-branches-or-default."""
from __future__ import annotations

from behavioral_harness import tags

_TAGS = {'sim2real:managed': 'true', 'sim2real:prefix': 'sim2real-refarch'}

CHECK = "refarch-glue-fresh-repository-has-no-branches-or-default"
GROUP = 'environment-fidelity'
SERVICES = ['codecommit']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """An unseeded repository lists no branches, has no defaultBranch key, and GetFolder on its root
    raises CommitDoesNotExistException; after one commit it lists `main` as branch and default.
    """
    cc = ctx.client('codecommit')

    name = ctx.unique_name('sim2real-refarch-glue-repo-')
    meta = cc.create_repository(
        repositoryName=name,
        repositoryDescription='ETL source code repository for Glue jobs',
        tags=_TAGS)['repositoryMetadata']
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=name))

    assert meta['repositoryName'] == name, (
        f'CreateRepository echoed repositoryName {meta["repositoryName"]!r}, expected {name!r}'
    )
    assert meta['repositoryDescription'] == 'ETL source code repository for Glue jobs', (
        f'the description came back {meta["repositoryDescription"]!r}'
    )
    assert 'defaultBranch' not in meta, (
        f'a repository with no commits reports defaultBranch={meta["defaultBranch"]!r}; the key must '
        f'be absent, because a default branch cannot exist before a commit does — and reporting one '
        f'is what makes the pipeline\'s "no branch named main" failure unexplainable'
    )
    for required in ('Arn', 'repositoryId', 'cloneUrlHttp', 'cloneUrlSsh', 'creationDate'):
        assert required in meta, (
            f'the repository metadata omits {required!r}: {sorted(meta)!r} — the repository itself '
            f'exists and every identity field is owed even with no commits'
        )

    branches = _branches(cc, name)
    assert branches == [], (
        f'the unseeded repository lists branches {branches!r}, expected none — and ListBranches must '
        f'return an empty list rather than raising, because that is how the caller distinguishes an '
        f'empty repository from a missing one'
    )

    code, message = _error(lambda: cc.get_folder(repositoryName=name, folderPath='/'))
    expected_message = 'Could not find commit HEAD'
    assert (code, message) == ('CommitDoesNotExistException', expected_message), (
        f'GetFolder on the root of an unseeded repository raised {code!r}: {message!r}, expected '
        f'CommitDoesNotExistException: {expected_message!r} — a FolderDoesNotExistException or a '
        f'RepositoryDoesNotExistException would both point the operator at the wrong missing thing'
    )

    # The differential barrier: one commit, and all three reads must change together.
    commit = cc.put_file(repositoryName=name, branchName='main', filePath='etl.py',
                         fileContent=b'print("sim2real etl")\n', commitMessage='seed')
    assert commit['commitId'], f'PutFile returned no commitId: {commit!r}'

    seeded = _branches(cc, name)
    assert seeded == ['main'], (
        f'after one commit on main the repository lists {seeded!r}, expected exactly ["main"] — if '
        f'this had stayed empty, the emptiness asserted above would prove nothing'
    )
    after = cc.get_repository(repositoryName=name)['repositoryMetadata']
    assert after.get('defaultBranch') == 'main', (
        f'after the first commit defaultBranch is {after.get("defaultBranch")!r}, expected "main" — '
        f'the first branch pushed becomes the default, and that transition is what the absent key '
        f'above was waiting on'
    )
    branch = cc.get_branch(repositoryName=name, branchName='main')['branch']
    assert branch['commitId'] == commit['commitId'], (
        f'GetBranch reports main at commit {branch["commitId"]!r}, expected the {commit["commitId"]!r} '
        f'PutFile just created'
    )


def _branches(cc, name: str) -> list:
    """All branch names of the repository, across every page, sorted."""
    out: list = []
    if cc.can_paginate('list_branches'):
        for page in cc.get_paginator('list_branches').paginate(repositoryName=name):
            out.extend(page['branches'])
    else:
        out = cc.list_branches(repositoryName=name)['branches']
    return sorted(out)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
