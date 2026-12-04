#!/usr/bin/env python3
# Copyright Istio Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Check a release against its reviewed, ordered patch series."""

import re
import subprocess
import sys

BASE = "3e7ac127f757dd3a5134a0fb2464ee2dfd3712e3"
HELD = (
    "4f1bdb81215b3c2512770f15ff738c13a5d5b9dc",
    "2f1b12db36d9e9020ba579b723183feab07c25ee",
    "4d6d29f55cb8f503379cd74f9a3b4dcc24c8866c",
)
MANIFEST = ".github/drj-release-series"
UPSTREAM = "https://github.com/istio/istio.git"
UPSTREAM_REF = "refs/heads/release-1.31"
UPSTREAM_TRACKING = "refs/remotes/release-fence/release-1.31"
# The reviewed source for istio/istio#63118 was rewritten when it landed.
UPSTREAM_REWRITES = {
    "3eb347087fd967e92b34586edb9ab85b83daef20": "936d0a59c2ca23f66d52b1426333bb3c0409cf62",
}
AUTHORED_PATHS = (".github/", "tools/docker-builder/", "releasenotes/")
SHA = re.compile(r"[0-9a-f]{40}")
SOURCE = re.compile(r"^(?:\(cherry picked from commit ([0-9a-f]{40})\)|Series-source: ([0-9a-f]{40}))$", re.MULTILINE)


def git(*args):
    return subprocess.check_output(["git", *args])


def require(condition, message):
    if not condition:
        raise ValueError(message)


def patch_id(commit, files=()):
    # Manifest bytes cannot contribute to the ID recorded inside the manifest.
    # The manifest path still contributes to the changed-file list.
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary",
               f"{commit}^1", commit, "--", f":(exclude){MANIFEST}",
               *(f":(literal){path}" for path in files))
    result = subprocess.check_output(["git", "patch-id", "--stable"], input=diff).split()
    return result[0].decode() if result else None


def changed_files(commit):
    output = git("diff", "--name-only", "--no-renames", "-z", f"{commit}^1", commit)
    return sorted(output.decode().split("\0")[:-1])


def ancestor(commit, branch):
    return subprocess.run(["git", "merge-base", "--is-ancestor", commit, branch], check=False).returncode == 0


def check(base, head, fork_main, held, release_line=None, *, upstream_line=None):
    require(all(SHA.fullmatch(sha) for sha in (base, head, fork_main, *held)),
            "expected full commit SHAs")
    require(base in git("rev-list", "--first-parent", head).decode().splitlines(),
            "release base is outside the candidate's first-parent history")
    require(ancestor(base, fork_main), "release base is outside fork main history")
    if release_line is not None:
        require(SHA.fullmatch(release_line), "expected a full release branch SHA")
        require(head in git("rev-list", "--first-parent", release_line).decode().splitlines(),
                "candidate is outside the release branch's first-parent history")

    commits = git("rev-list", "--first-parent", "--reverse", f"{base}..{head}").decode().splitlines()
    manifest = git("show", f"{head}:{MANIFEST}").decode()
    rows = [line.split("\t") for line in manifest.splitlines() if line and not line.startswith("#")]
    require(commits and len(commits) == len(rows), "release commit count differs from manifest")

    denied = {patch_id(commit) for commit in held}
    require(None not in denied, "held commit is missing a patch ID")
    main_sources = {}
    main_commits = set(git("rev-list", f"{base}..{fork_main}").decode().splitlines())
    use_network = upstream_line is None
    for commit in main_commits:
        main_sources.setdefault(patch_id(commit), set()).add(commit)

    for position, (commit, row) in enumerate(zip(commits, rows), start=1):
        require(len(git("rev-list", "--parents", "-n", "1", commit).split()) == 2,
                f"release commit {position} is not single-parent")
        require(len(row) == 4, f"manifest row {position} must have four columns")
        source, expected, resolution, files = row
        paths = files.split(",")
        require(SHA.fullmatch(source) and SHA.fullmatch(expected), f"manifest row {position} has an invalid SHA")
        require(resolution in ("clean", "authored") or resolution.startswith("hand-resolved:"),
                f"manifest row {position} has an invalid resolution")
        actual = patch_id(commit)
        require(actual not in denied and source not in held and commit not in held,
                f"release commit {position} matches a held patch")
        require(actual == expected, f"release commit {position} differs from the manifest patch ID")
        require(changed_files(commit) == paths, f"release commit {position} differs from the manifest files")
        sources = SOURCE.findall(git("show", "-s", "--format=%B", commit).decode())
        require(len(sources) == 1 and source in sources[0],
                f"release commit {position} source differs from the manifest")
        # A source commit and the merge that landed it can have the same patch
        # ID. In that case only the explicitly named source may supply the row.
        require(actual not in main_sources or source in main_sources[actual],
                f"release commit {position} matches an unlisted fork-main patch")
        if resolution == "authored":
            require(not sources[0][0] and all(path.startswith(AUTHORED_PATHS) for path in paths),
                    f"release commit {position} has unauthorized authored files or source")
            continue
        require(sources[0][0] == source, f"release commit {position} requires a cherry-pick source")
        if source not in main_commits:
            if upstream_line is None:
                git("fetch", "--no-tags", "--no-write-fetch-head", UPSTREAM, f"+{UPSTREAM_REF}:{UPSTREAM_TRACKING}")
                upstream_line = git("rev-parse", UPSTREAM_TRACKING).decode().strip()
            landed = UPSTREAM_REWRITES.get(source, source)
            require(ancestor(landed, upstream_line), f"release commit {position} source is outside upstream release history")
            if landed != source:
                if use_network:
                    git("fetch", "--no-tags", "--no-write-fetch-head", UPSTREAM, source)
                require(changed_files(source) == changed_files(landed) and patch_id(source) == patch_id(landed),
                        f"release commit {position} source does not match the landed upstream patch")
        if resolution == "clean":
            require(patch_id(source) == actual, f"release commit {position} differs from its source patch")
        else:
            path, separator, hunk = resolution.removeprefix("hand-resolved:").partition("#")
            source_paths = set(changed_files(source))
            reviewed = sorted(set(paths) - {MANIFEST, path})
            require(separator and hunk and path in source_paths and path in paths and reviewed,
                    f"manifest row {position} must name a resolved file and hunk")
            require(reviewed == sorted(source_paths - {path}) and
                    patch_id(source, reviewed) == patch_id(commit, reviewed),
                    f"release commit {position} differs from untouched source hunks")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: release_series.py <candidate-sha> <fork-main-sha> [<release-branch-sha>]")
    try:
        check(BASE, sys.argv[1], sys.argv[2], HELD, *sys.argv[3:])
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"release series: {error}")
