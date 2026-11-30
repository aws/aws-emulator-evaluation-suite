"""refarch-glue-branch-via-put-file-and-create-commit-agree."""
from __future__ import annotations

from behavioral_harness import tags

_TAGS = {'sim2real:managed': 'true', 'sim2real:prefix': 'sim2real-refarch'}

CHECK = "refarch-glue-branch-via-put-file-and-create-commit-agree"
GROUP = 'environment-fidelity'
SERVICES = ['codecommit']


@tags('axis:happy-path', 'cap:c1', 'concern:negative-classes', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """PutFile and CreateCommit both create `main` on an empty repository without a parent and
    agree on tree, blob and default branch; once a commit exists, a parentless PutFile is rejected
    with ParentCommitIdRequiredException and succeeds with the parent.
    """
    cc = ctx.client('codecommit')

    # Route one: PutFile onto a branch that does not exist yet.
    first = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=first, tags=_TAGS)
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=first))
    put = cc.put_file(repositoryName=first, branchName='main', filePath='etl.py',
                      fileContent=b'print("sim2real etl")\n', commitMessage='seed via put_file')
    assert _branches(cc, first) == ['main'], (
        f'after PutFile the repository lists {_branches(cc, first)!r}, expected ["main"]'
    )
    assert put['commitId'] and put['blobId'] and put['treeId'], (
        f'PutFile returned {put!r}; a commit id, a blob id and a tree id are all owed, and the pipeline '
        f'Source action reports the commit id as its resolved revision'
    )

    # Route two: CreateCommit with a putFiles list, onto a branch that does not exist yet.
    second = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=second, tags=_TAGS)
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=second))
    commit = cc.create_commit(
        repositoryName=second, branchName='main', commitMessage='seed via create_commit',
        putFiles=[{'filePath': 'etl.py', 'fileContent': b'print("sim2real etl")\n'}])
    assert _branches(cc, second) == ['main'], (
        f'after CreateCommit the repository lists {_branches(cc, second)!r}, expected ["main"]'
    )

    # The two routes agree on everything content-addressed, and differ only where they must.
    assert commit['treeId'] == put['treeId'], (
        f'CreateCommit produced treeId {commit["treeId"]!r} and PutFile produced {put["treeId"]!r} for '
        f'identical content — a tree id is content-addressed, so two routes writing the same bytes at '
        f'the same path must produce the same tree'
    )
    assert commit['commitId'] != put['commitId'], (
        f'both routes produced commitId {commit["commitId"]!r}; the commit messages differ, so the '
        f'commit ids must differ even though the trees match'
    )
    for repository in (first, second):
        metadata = cc.get_repository(repositoryName=repository)['repositoryMetadata']
        assert metadata['defaultBranch'] == 'main', (
            f'{repository!r} reports defaultBranch {metadata.get("defaultBranch")!r} after seeding, '
            f'expected main — the first branch pushed becomes the default whichever route created it'
        )
        content = cc.get_file(repositoryName=repository, filePath='etl.py')
        assert content['fileContent'] == b'print("sim2real etl")\n', (
            f'{repository!r} holds etl.py as {content["fileContent"]!r}, expected the seeded bytes'
        )
        assert content['blobId'] == put['blobId'], (
            f'{repository!r} reports blobId {content["blobId"]!r} for etl.py, expected the '
            f'content-addressed {put["blobId"]!r}'
        )

    # The state-dependent precondition: the same call that was legal on an empty repository is now
    # rejected without the parent it did not previously need.
    code, message = _error(lambda: cc.put_file(
        repositoryName=first, branchName='main', filePath='other.py',
        fileContent=b'print("second")\n', commitMessage='no parent'))
    assert code == 'ParentCommitIdRequiredException', (
        f'PutFile onto a branch that already has a commit, with no parentCommitId, raised {code!r}, '
        f'expected ParentCommitIdRequiredException — the same call was legal on the empty repository, '
        f'so this precondition is a property of the STATE and not of the request'
    )
    expected_message = (
        'A parent commit ID is required. Either use GetBranch to retrieve the latest commit ID for '
        'the branch, or use a Git command such as git pull or git log, and then try again.'
    )
    assert message == expected_message, (
        f'the ParentCommitIdRequiredException message should be {expected_message!r}, got {message!r}'
    )
    assert sorted(_files(cc, first)) == ['etl.py'], (
        f'{first!r} holds {sorted(_files(cc, first))!r} after the rejected PutFile, expected only '
        f'etl.py — a rejected write must not land'
    )

    # And with the parent supplied, the same call succeeds and advances the branch.
    advanced = cc.put_file(repositoryName=first, branchName='main', filePath='other.py',
                           fileContent=b'print("second")\n', commitMessage='with parent',
                           parentCommitId=put['commitId'])
    assert advanced['commitId'] != put['commitId'], (
        f'the parented PutFile reported commitId {advanced["commitId"]!r}, the same as its parent'
    )
    assert cc.get_branch(repositoryName=first, branchName='main')[
        'branch']['commitId'] == advanced['commitId'], (
        f'main points at {cc.get_branch(repositoryName=first, branchName="main")["branch"]["commitId"]!r} '
        f'after the parented write, expected {advanced["commitId"]!r} — the branch has to advance to '
        f'the new commit, which is what a push does and what re-triggers the pipeline'
    )
    assert sorted(_files(cc, first)) == ['etl.py', 'other.py'], (
        f'{first!r} holds {sorted(_files(cc, first))!r} after the parented write, expected both files'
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


def _files(cc, name: str) -> list:
    """The repository root's files, from the folder listing rather than by string surgery."""
    folder = cc.get_folder(repositoryName=name, folderPath='/')
    return [f['relativePath'] for f in folder.get('files') or []]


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
