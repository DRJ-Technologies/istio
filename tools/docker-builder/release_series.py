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

BASE = "410a6f8663ca5b037432b1bde1046247c7cb1b2b"
SOURCE_BASE = "190ae921b848ec010b8be4457533837ed8fce258"
SOURCE_HEAD = "e8e3f8169301cca78f2fddd9e622c9958a060670"
HELD = (
    "4f1bdb81215b3c2512770f15ff738c13a5d5b9dc",
    "2f1b12db36d9e9020ba579b723183feab07c25ee",
    "4d6d29f55cb8f503379cd74f9a3b4dcc24c8866c",
)
# Map each omitted source to its upstream replacement. None means
# ancestry only, while an empty tuple compares the whole patch.
DROPPED = {
    "b330ce43c7b29fd6a8ffc0aaadfdbd861be42298": (BASE, None),
    "3f0cfab0a15893cabc5767bcbf85004a1619af45": ("fd1d9adc5649a4fa151ac8c2a33f5f7647446902", None),
    "d06c0a07b8ba1a60790fdac08a6c5a99c3dbf8a5": ("3eb347087fd967e92b34586edb9ab85b83daef20", ()),
    "1fa947044ec387cfe0fa67de7df783a565aca844": ("25e57677be7f3a9fffcac256792b74b15e1487b2", ()),
    "e8e3f8169301cca78f2fddd9e622c9958a060670": (
        "19855f362935a312484586d42c51e7f911eaeb2f",
        ("pilot/pkg/networking/core/cluster_waypoint.go",),
    ),
}
REPLACED = (
    "55ca434e02ef56c4d54075407d30b6c2be2bd979",
    "8a225fab41065529d6f685adbdc2c9eac486fa03",
)
REPLACEMENT_MESSAGES = {
    "8a225fab41065529d6f685adbdc2c9eac486fa03": "fix(build): require the Go 1.26.11 security patch\n",
}
MANIFEST = ".github/drj-release-series"
AUTHORED_PATHS = (".github/", "tools/docker-builder/")
SHA = re.compile(r"[0-9a-f]{40}")


def git(*args):
    return subprocess.check_output(["git", *args])


def require(condition, message):
    if not condition:
        raise ValueError(message)


def patch_id(commit, files=(), *, held=False):
    # Zero context tolerates changes beside the patch. The manifest cannot
    # contribute its own digest. Also check held patches without whitespace
    # so reindentation alone cannot bring them back.
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary",
               "--unified=0", f"{commit}^1", commit, "--", f":(exclude){MANIFEST}",
               *(f":(literal){path}" for path in files))
    mode = "--stable" if held else "--verbatim"
    result = subprocess.check_output(["git", "patch-id", mode], input=diff).split()
    return result[0].decode() if result else None


def changed_files(commit):
    output = git("diff", "--name-only", "--no-renames", "-z", f"{commit}^1", commit)
    return sorted(output.decode().split("\0")[:-1])


def author_and_message(commit):
    fields = git("show", "-s", "--format=format:%an%x00%ae%x00%aI%x00%B", commit).split(b"\0", 3)
    return fields[:3], fields[3]


def fixture_path(path):
    if path.startswith("manifests/"):
        return False
    basename = path.rsplit("/", 1)[-1]
    return (basename.endswith("_test.go")
            or (".golden" in basename and not basename.endswith(".go"))
            or "/testdata/" in f"/{path}")


def check(base, head, source_base, source_head, held, *, dropped=None, replaced=(),
          replacement_messages=None, release_line=None):
    dropped = dropped or {}
    replacement_messages = replacement_messages or {}
    require(set(replacement_messages) <= set(replaced), "message override is outside the replacement sources")
    upstream_picks = tuple(upstream for upstream, _ in dropped.values())
    revisions = (base, head, source_base, source_head, *held, *dropped, *upstream_picks, *replaced)
    require(all(SHA.fullmatch(sha) for sha in revisions), "expected full commit SHAs")
    require(base in git("rev-list", "--first-parent", head).decode().splitlines(),
            "release base is outside the candidate's first-parent history")
    if release_line is not None:
        require(SHA.fullmatch(release_line), "expected a full release branch SHA")
        require(head in git("rev-list", "--first-parent", release_line).decode().splitlines(),
                "candidate is outside the release branch's first-parent history")

    sources = git("rev-list", "--reverse", "--topo-order", "--no-merges",
                  f"{source_base}..{source_head}").decode().splitlines()
    require(set(dropped) <= set(sources), "dropped patch is outside the old release series")
    for source, (upstream, paths) in dropped.items():
        ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", upstream, base], check=False)
        require(ancestry.returncode == 0, f"upstream commit {upstream} for dropped source {source} is outside the release base")
        if paths is not None:
            expected = patch_id(source, paths)
            require(expected is not None and expected == patch_id(upstream, paths),
                    f"upstream commit {upstream} differs from dropped source {source}")
    sources = [source for source in sources if source not in dropped]
    commits = git("rev-list", "--first-parent", "--reverse", f"{base}..{head}").decode().splitlines()
    manifest = git("show", f"{head}:{MANIFEST}").decode()
    rows = [line.split("\t") for line in manifest.splitlines() if line and not line.startswith("#")]
    require(commits and len(commits) == len(rows), "release commit count differs from manifest")

    denied = {patch_id(commit, held=True) for commit in held}
    require(None not in denied, "held commit is missing a patch ID")
    position = 0
    for commit, row in zip(commits, rows):
        require(len(git("rev-list", "--parents", "-n", "1", commit).split()) == 2,
                "release commit is not single-parent")
        require(len(row) == 4, "manifest row must have four columns")
        source, expected, resolution, files = row
        actual_paths = changed_files(commit)
        require(SHA.fullmatch(expected), "manifest row has an invalid patch ID")
        require(patch_id(commit, held=True) not in denied and source not in held and commit not in held,
                "release commit matches a held patch")
        actual = patch_id(commit)
        require(actual == expected, "release commit differs from the manifest patch ID")
        require(actual_paths == files.split(","), "release commit differs from the manifest files")
        if resolution == "authored":
            require(source == "-" and position == len(sources)
                    and all(path.startswith(AUTHORED_PATHS) for path in actual_paths),
                    "release commit has unauthorized authored files or source")
            continue

        require(position < len(sources) and source == sources[position],
                "release commit differs from the old release order or source")
        position += 1
        source_author, source_message = author_and_message(source)
        author, message = author_and_message(commit)
        if source in replacement_messages:
            message_matches = message == replacement_messages[source].encode()
        else:
            message_matches = message.rstrip(b"\n") == source_message.rstrip(b"\n")
        require(author == source_author and message_matches,
                "release commit differs from the source author or message")
        source_paths = set(changed_files(source)) - {MANIFEST}
        candidate_paths = set(actual_paths) - {MANIFEST}
        require(source_paths <= candidate_paths, "release commit omits source files")
        added = candidate_paths - source_paths
        if resolution == "clean":
            require(not added, "clean release commit adds files")
            require(source not in replaced and actual == patch_id(source),
                    "release commit differs from its source patch")
            continue

        kind, _, notes = resolution.partition(":")
        require(kind == ("replacement" if source in replaced else "resolved"),
                "manifest row has an invalid resolution")
        resolved = set()
        for note in notes.split(";"):
            path, separator, hunk = note.partition("#")
            require(path in candidate_paths and separator and hunk and path not in resolved,
                    "manifest row must name each resolved file and hunk")
            resolved.add(path)
        require(not added or kind == "resolved" and added <= resolved and all(fixture_path(path) for path in added),
                "release commit has unreviewed added files")
        untouched = sorted(source_paths - resolved)
        if untouched:
            require(patch_id(source, untouched) == patch_id(commit, untouched),
                    "release commit differs from untouched source hunks")
    require(position == len(sources), "release series omits an old release source")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: release_series.py <candidate-sha> [<release-branch-sha>]")
    try:
        check(BASE, sys.argv[1], SOURCE_BASE, SOURCE_HEAD, HELD, dropped=DROPPED, replaced=REPLACED,
              replacement_messages=REPLACEMENT_MESSAGES,
              release_line=sys.argv[2] if len(sys.argv) == 3 else None)
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"release series: {error}")
