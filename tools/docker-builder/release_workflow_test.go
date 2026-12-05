// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	testenv "istio.io/istio/pkg/test/env"
)

func TestReleaseSeriesFence(t *testing.T) {
	for _, tc := range []struct{ name, finding string }{
		{name: "reviewed order"},
		{name: "omitted source", finding: "release series omits an old release source"},
		{name: "reordered", finding: "differs from the old release order or source"},
		{name: "outside upstream base", finding: "release base is outside the candidate's first-parent history"},
		{name: "absent upstream drop", finding: "is outside the release base"},
		{name: "changed upstream drop", finding: "differs from dropped source"},
		{name: "wrong author or message", finding: "differs from the source author or message"},
		{name: "extra file", finding: "differs from the manifest patch ID"},
		{name: "wrong file list", finding: "differs from the manifest files"},
		{name: "multiple resolutions"},
		{name: "unlisted resolution", finding: "differs from untouched source hunks"},
		{name: "reviewed added fixture"},
		{name: "unlisted added fixture", finding: "has unreviewed added files"},
		{name: "added production file", finding: "has unreviewed added files"},
		{name: "added Go file named golden", finding: "has unreviewed added files"},
		{name: "clean added fixture", finding: "clean release commit adds files"},
		{name: "reviewed replacement"},
		{name: "unlisted replacement message", finding: "differs from the source author or message"},
		{name: "unexpected replacement", finding: "manifest row has an invalid resolution"},
		{name: "held patch in manifest", finding: "matches a held patch"},
		{name: "authored before sources complete", finding: "has unauthorized authored files or source"},
		{name: "authored production file", finding: "has unauthorized authored files"},
		{name: "outside release first parent", finding: "outside the release branch's first-parent history"},
		{name: "merge commit", finding: "is not single-parent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			git := func(args ...string) string {
				t.Helper()
				cmd := exec.Command("git", args...)
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			const manifest = ".github/drj-release-series"
			write := func(path, data string) {
				t.Helper()
				proxyFixtureWrite(t, filepath.Join(root, path), []byte(data+"\n"), 0o600)
				git("add", path)
			}
			commit := func(message string, files ...string) string {
				t.Helper()
				for _, file := range files {
					write(file, file+" fixture")
				}
				git("commit", "-qm", message)
				return git("rev-parse", "HEAD")
			}
			patchID := func(sha string) string {
				t.Helper()
				gitDiff := exec.Command("git", "diff", "--no-renames", "--binary", "--unified=0",
					sha+"^1", sha, "--", ":(exclude)"+manifest)
				gitDiff.Dir = root
				diff, err := gitDiff.Output()
				if err != nil {
					t.Fatal(err)
				}
				patch := exec.Command("git", "patch-id", "--verbatim")
				patch.Dir = root
				patch.Stdin = strings.NewReader(string(diff))
				out, err := patch.Output()
				if err != nil || len(strings.Fields(string(out))) != 2 {
					t.Fatalf("patch ID: %v %s", err, out)
				}
				return strings.Fields(string(out))[0]
			}
			row := func(source, commit, resolution, files string) string {
				return fmt.Sprintf("%s\t%s\t%s\t%s\n", source, patchID(commit), resolution, files)
			}
			git("init", "-q")
			git("config", "user.name", "Fixture")
			git("config", "user.email", "fixture@example.com")
			oldBase := commit("old base", "base")
			first := commit("first", "first")
			last := commit("last", "code.go", "fixture.go", "test.go")
			git("checkout", "-q", "--detach", oldBase)
			held := commit("held", "held")
			git("checkout", "-q", "--detach", oldBase)
			base := commit("new upstream base", "upstream")
			if tc.name == "outside upstream base" {
				git("checkout", "-q", "--detach", oldBase)
			}

			var rows string
			switch tc.name {
			case "reordered":
				git("cherry-pick", last, first)
				rows = row(last, last, "clean", "code.go,fixture.go,test.go") +
					row(first, first, "clean", manifest+",first")
			default:
				git("cherry-pick", first)
				rows = row(first, first, "clean", "first")
				if tc.name == "omitted source" {
					rows = row(first, first, "clean", manifest+",first")
					break
				}
				if tc.name == "authored before sources complete" {
					authored := commit("authored between sources", ".github/authored")
					rows += row("-", authored, "authored", ".github/authored")
				}
				git("cherry-pick", last)
				resolution := "clean"
				if tc.name == "multiple resolutions" || tc.name == "unlisted resolution" {
					write("fixture.go", "resolved fixture")
					write("test.go", "resolved test")
					git("commit", "--amend", "-q", "--no-edit")
					resolution = "resolved:fixture.go#fixture"
					if tc.name == "multiple resolutions" {
						resolution += ";test.go#test"
					}
				}
				addedFixture := tc.name == "reviewed added fixture" || tc.name == "unlisted added fixture" || tc.name == "clean added fixture"
				if addedFixture {
					write("render.golden", "reviewed output")
					git("commit", "--amend", "-q", "--no-edit")
					resolution = "resolved:fixture.go#fixture"
					if tc.name == "reviewed added fixture" {
						resolution += ";render.golden#rendered output"
					}
					if tc.name == "clean added fixture" {
						resolution = "clean"
					}
				}
				var addedProduction string
				switch tc.name {
				case "added production file":
					addedProduction = "unreviewed.go"
				case "added Go file named golden":
					addedProduction = "x.golden.go"
				}
				if addedProduction != "" {
					write(addedProduction, "new production source")
					git("commit", "--amend", "-q", "--no-edit")
					resolution = "resolved:" + addedProduction + "#new production source"
				}
				if tc.name == "reviewed replacement" || tc.name == "unexpected replacement" || tc.name == "unlisted replacement message" {
					resolution = "replacement:fixture.go#generated replacement"
				}
				if tc.name == "reviewed replacement" || tc.name == "unlisted replacement message" || tc.name == "wrong author or message" {
					git("commit", "--amend", "-qm", "changed message")
				}
				candidate := git("rev-parse", "HEAD")
				files := manifest + ",code.go,fixture.go,test.go"
				if addedFixture {
					files = manifest + ",code.go,fixture.go,render.golden,test.go"
				}
				if addedProduction != "" {
					files += "," + addedProduction
				}
				switch tc.name {
				case "extra file":
					write("extra", "unlisted edit")
				case "wrong file list":
					files = manifest + ",code.go,fixture.go,other"
				case "held patch in manifest", "merge commit", "authored production file":
					files = "code.go,fixture.go,test.go"
				}
				rows += row(last, candidate, resolution, files)
			}
			releaseLine := git("rev-parse", "HEAD")
			switch tc.name {
			case "held patch in manifest":
				git("cherry-pick", held)
				rows += row("-", held, "authored", manifest+",held")
			case "merge commit":
				git("merge", "-q", "--no-ff", "-m", "merge fixture", held)
				rows += "unused\n"
			case "authored production file":
				extra := commit("extra", "production.go")
				rows += row("-", extra, "authored", manifest+",production.go")
			}
			write(manifest, rows)
			git("commit", "--amend", "--no-edit", "-q")
			head := git("rev-parse", "HEAD")
			if tc.name != "outside release first parent" {
				releaseLine = head
			}
			script := `import sys
sys.path.insert(0, sys.argv[1])
from release_series import check
base, head, old_base, last, held, release_line, case = sys.argv[2:9]
dropped = {}
if case == "absent upstream drop":
    dropped[last] = (held, None)
elif case == "changed upstream drop":
    dropped[last] = (base, ())
replaced = (last,) if case in ("reviewed replacement", "unlisted replacement message") else ()
messages = {last: "changed message\n"} if case == "reviewed replacement" else {}
try:
    check(base, head, old_base, last, (held,), dropped=dropped, replaced=replaced,
          replacement_messages=messages, release_line=release_line)
except ValueError as error:
    sys.exit(str(error))
`
			cmd := exec.Command("python3", "-B", "-c", script,
				filepath.Join(testenv.IstioSrc, "tools/docker-builder"), base, head, oldBase, last, held, releaseLine, tc.name)
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if tc.finding == "" && err != nil || tc.finding != "" && (err == nil || !strings.Contains(string(out), tc.finding)) {
				t.Fatalf("fence: want %q, got %v %s", tc.finding, err, out)
			}
		})
	}
}

func TestReleasePilotEnvoy(t *testing.T) {
	for _, tc := range []struct{ name, finding string }{
		{name: "matching inputs"},
		{name: "missing binary", finding: "No such file"},
		{name: "wrong SHA-256", finding: "Envoy SHA-256 mismatch"},
		{name: "wrong ELF machine", finding: "Envoy ELF header mismatch"},
		{name: "wrong ELF class", finding: "Envoy ELF header mismatch"},
		{name: "wrong checksums", finding: "checksums differ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			input, output := filepath.Join(root, "download"), filepath.Join(root, "prepared")
			platforms := map[string]map[string]any{}
			var sums strings.Builder
			for _, target := range []struct {
				arch    string
				machine uint16
			}{{"amd64", 62}, {"arm64", 183}} {
				data := proxyFixtureELF(target.machine)
				if target.arch == "arm64" {
					switch tc.name {
					case "wrong ELF machine":
						data = proxyFixtureELF(62)
					case "wrong ELF class":
						data[4] = 1
					}
				}
				sum := fmt.Sprintf("%x", sha256.Sum256(data))
				platforms[target.arch] = map[string]any{"sha256": sum, "elf_class": "ELF64", "elf_machine": target.machine}
				fmt.Fprintf(&sums, "%s  envoy-%s\n", sum, target.arch)
				if target.arch == "arm64" && tc.name == "missing binary" {
					continue
				}
				if target.arch == "arm64" && tc.name == "wrong SHA-256" {
					data = append(data, 1)
				}
				proxyFixtureWrite(t, filepath.Join(input, "envoy-"+target.arch), data, 0o600)
			}
			if tc.name == "wrong checksums" {
				sums.WriteString("unexpected\n")
			}
			proxyFixtureWrite(t, filepath.Join(input, "SHA256SUMS"), []byte(sums.String()), 0o600)
			pins := filepath.Join(root, "pins.json")
			data, err := json.Marshal(map[string]any{"envoy": map[string]any{"platforms": platforms}})
			if err != nil {
				t.Fatal(err)
			}
			proxyFixtureWrite(t, pins, data, 0o600)
			script := filepath.Join(testenv.IstioSrc, "tools/docker-builder/release_pilot.py")
			out, err := exec.Command("python3", "-B", script, pins, "verify-envoy", input, output).CombinedOutput()
			if tc.finding != "" && (err == nil || !strings.Contains(string(out), tc.finding)) || tc.finding == "" && err != nil {
				t.Fatalf("Envoy validation: want %q, got %v %s", tc.finding, err, out)
			}
			for _, arch := range []string{"amd64", "arm64"} {
				path := filepath.Join(output, "native-proxy-extracted-"+arch, "usr/local/bin/envoy")
				info, err := os.Stat(path)
				if tc.finding == "" && (err != nil || info.Mode().Perm()&0o111 == 0) {
					t.Fatalf("missing executable for %s: %v", arch, err)
				}
				if tc.finding != "" && !os.IsNotExist(err) {
					t.Fatalf("failed validation staged %s: %v", arch, err)
				}
			}
		})
	}
}

func TestReleasePilotWorkflowRef(t *testing.T) {
	const release = "refs/heads/release-1.31.5-drj.1"
	const tag = "refs/tags/1.31.5-drj.1-r.2"
	const artifact = "1.31.5-drj.1-r.2-distroless"
	for _, tc := range []struct {
		name, ref, input, proxyRun, mode string
	}{
		{name: "release branch", ref: release, input: artifact, mode: "attested"},
		{name: "matching tag", ref: tag, input: artifact, mode: "attested"},
		{name: "full source fallback", ref: tag, input: artifact, mode: "full"},
		{name: "other branch", ref: "refs/heads/other", input: artifact},
		{name: "other tag", ref: "refs/tags/1.31.5-drj.1-r.1", input: artifact},
		{name: "invalid artifact", ref: release, input: "1.31.5-drj.1-r.0-distroless"},
		{name: "proxy override", ref: release, input: artifact, proxyRun: "123"},
		{name: "tag points elsewhere", ref: release, input: artifact},
		{name: "fence failure", ref: tag, input: artifact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			pins, err := os.ReadFile(filepath.Join(testenv.IstioSrc, ".github/drj-release-inputs.json"))
			if err != nil {
				t.Fatal(err)
			}
			proxyFixtureWrite(t, filepath.Join(root, ".github/drj-release-inputs.json"), pins, 0o600)
			commands := filepath.Join(root, "commands")
			proxyFixtureWrite(t, filepath.Join(commands, "git"), []byte(`#!/bin/bash
set -euo pipefail
test "$1" = rev-parse
case "$2" in
  'refs/tags/1.31.5-drj.1-r.2^{commit}')
    if [[ "$CASE" == 'tag points elsewhere' ]]; then echo other; else echo "$GITHUB_SHA"; fi ;;
  refs/remotes/origin/release-1.31.5-drj.1) echo release ;;
  *) exit 1 ;;
esac
`), 0o700)
			proxyFixtureWrite(t, filepath.Join(commands, "python3"), []byte(`#!/bin/bash
set -euo pipefail
if [[ "$1" == tools/docker-builder/release_series.py ]]; then
  test "$2 $3" = "$GITHUB_SHA release"
  test "$CASE" != 'fence failure'
else
  test "$*" = '-B tools/docker-builder/release_pilot.py .github/drj-release-inputs.json check-dependencies'
fi
`), 0o700)
			output := filepath.Join(root, "output")
			cmd := exec.Command("bash", "-c", proxyWorkflowStep(t, "release", "Validate release ref and inputs"))
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+commands+":"+os.Getenv("PATH"),
				"GITHUB_OUTPUT="+output, "GITHUB_REF="+tc.ref, "GITHUB_SHA="+strings.Repeat("a", 40),
				"INPUT_ARTIFACT_TAG="+tc.input, "PROXY_RUN_ID="+tc.proxyRun, "CASE="+tc.name,
				fmt.Sprintf("RELEASE_FULL_BUILD=%t", tc.mode == "full"))
			out, err := cmd.CombinedOutput()
			if tc.mode == "" {
				if err == nil {
					t.Fatal("wrong ref or unqualified head was accepted")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("failed release validation emitted build inputs")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid ref: %v %s", err, out)
			}
			got, err := os.ReadFile(output)
			if err != nil || !strings.HasPrefix(string(got), "mode="+tc.mode+"\n") {
				t.Fatalf("release mode: %v %s", err, got)
			}
		})
	}
}

func TestReleasePilotBuildHold(t *testing.T) {
	cmd := exec.Command("bash", "-c", proxyWorkflowStep(t, "release", "Hold release builds"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "disabled pending build qualification") {
		t.Fatalf("release build hold: %v %s", err, out)
	}
}

func TestReleasePilotOutput(t *testing.T) {
	binary, revision := inspectGoBinary(t, "release-pilot", false)
	goVersion, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Fatal(err)
	}
	const tag = "1.31.5-drj.1-r.2-distroless"
	for _, tc := range []struct{ name, finding string }{
		{name: "clean"},
		{name: "amd64 Envoy file", finding: "contains usr/local/bin/envoy"},
		{name: "arm64 Envoy file", finding: "contains opt/other/envoy"},
		{name: "wrong source", finding: "is not the recorded source"},
		{name: "wrong Go", finding: "uses Go"},
		{name: "missing arm64", finding: "images for"},
		{name: "extra proxy layout", finding: "artifact holds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source, goPin := revision, strings.TrimSpace(string(goVersion))
			amd64 := map[string][]byte{"usr/local/bin/pilot-discovery": binary}
			arm64 := map[string][]byte{"usr/local/bin/pilot-discovery": binary}
			switch tc.name {
			case "amd64 Envoy file":
				amd64["usr/local/bin/envoy"] = []byte("fixture")
			case "arm64 Envoy file":
				arm64["opt/other/envoy"] = []byte("fixture")
			case "wrong source":
				source = strings.Repeat("a", 40)
			case "wrong Go":
				goPin = "go1.0.0"
			case "extra proxy layout":
				if err := os.Mkdir(filepath.Join(root, "proxyv2"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			images := []inspectImage{
				{platform: "linux/amd64", configPlatform: "linux/amd64", files: amd64},
				{platform: "linux/arm64", configPlatform: "linux/arm64", files: arm64},
			}
			if tc.name == "missing arm64" {
				images = images[:1]
			}
			inspectLayout(t, filepath.Join(root, "pilot"), tag, images)
			script := `import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from inspect_oci import inspect
inspection, result, _ = inspect(Path(sys.argv[2]), "fixture", {
    "source": sys.argv[3], "tag": sys.argv[4], "go": sys.argv[5],
})
if inspection.findings:
    sys.exit("\n".join(inspection.findings))
print(result["pilot"]["selected_index_digest"])
for child in result["pilot"]["children"]:
    print(child["manifest"])
`
			out, err := exec.Command("python3", "-B", "-c", script,
				filepath.Join(testenv.IstioSrc, "tools/docker-builder"), root, source, tag, goPin).CombinedOutput()
			if tc.finding != "" {
				if err == nil || !strings.Contains(string(out), tc.finding) {
					t.Fatalf("missing finding %q: %v %s", tc.finding, err, out)
				}
			} else if err != nil || strings.Count(string(out), "sha256:") != 3 {
				t.Fatalf("missing Pilot index and both platform digests: %v %s", err, out)
			}
		})
	}
}

func TestReleasePilotProvenance(t *testing.T) {
	binary, revision := inspectGoBinary(t, "release-provenance", false)
	goVersion, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Fatal(err)
	}
	const tag = "1.31.5-drj.1-r.2-distroless"
	for _, tc := range []struct{ name, finding string }{
		{name: "attested"},
		{name: "full"},
		{name: "missing runner version", finding: "ImageVersion is missing"},
		{name: "wrong buildx", finding: "buildx version mismatch"},
		{name: "wrong Go", finding: "Go toolchain mismatch"},
		{name: "wrong base", finding: "Pilot base layers differ"},
		{name: "wrong proxy pin", finding: "proxy pin mismatch"},
		{name: "wrong ztunnel pin", finding: "ztunnel pin mismatch"},
		{name: "changed Envoy", finding: "staged release Envoy changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			artifact := filepath.Join(root, "result")
			files := map[string][]byte{"usr/local/bin/pilot-discovery": binary}
			inspectLayout(t, filepath.Join(artifact, "pilot"), tag, []inspectImage{
				{platform: "linux/amd64", configPlatform: "linux/amd64", files: files},
				{platform: "linux/arm64", configPlatform: "linux/arm64", files: files},
			})
			write := func(name string, data []byte) {
				t.Helper()
				proxyFixtureWrite(t, filepath.Join(root, name), data, 0o600)
			}
			write(".github/drj-release-series", []byte("source fixture\n"))
			write("istio.deps", []byte(`[{"name":"PROXY_REPO_SHA","lastStableSHA":"proxy"},{"name":"ZTUNNEL_REPO_SHA","lastStableSHA":"ztunnel"}]`))
			proxy, ztunnel, goPin, runner := "proxy", "ztunnel", strings.TrimSpace(string(goVersion)), "test-version"
			switch tc.name {
			case "wrong proxy pin":
				proxy = "other"
			case "wrong ztunnel pin":
				ztunnel = "other"
			case "wrong Go":
				goPin = "go1.0.0"
			case "missing runner version":
				runner = ""
			}
			envoy := []byte("Envoy fixture")
			sums := map[string]map[string]string{}
			for _, arch := range []string{"amd64", "arm64"} {
				sums[arch] = map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(envoy))}
				staged := envoy
				if tc.name == "changed Envoy" && arch == "arm64" {
					staged = []byte("changed")
				}
				write("native-proxy-extracted-"+arch+"/usr/local/bin/envoy", staged)
			}
			pins, err := json.Marshal(map[string]any{
				"proxy_sha": proxy, "ztunnel_sha": ztunnel, "go": goPin,
				"buildx": "v0.30.1", "distroless_base": "base@index",
				"envoy": map[string]any{"run": 123, "index_digest": "envoy-index", "platforms": sums},
			})
			if err != nil {
				t.Fatal(err)
			}
			write("pins.json", pins)
			// Present the fixture's actual OCI index and child manifest
			// bytes as a registry base. No registry or Docker daemon is used.
			proxyFixtureWrite(t, filepath.Join(root, "bin/docker"), []byte(`#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

if sys.argv[1:] == ["buildx", "version"]:
    print("buildx", "v0.0.1" if os.environ["CASE"] == "wrong buildx" else "v0.30.1")
elif sys.argv[1:4] == ["buildx", "imagetools", "inspect"]:
    root = Path("result/pilot")
    descriptor = json.loads((root / "index.json").read_text())["manifests"][0]
    ref = sys.argv[-1].split("@")[1]
    digest = descriptor["digest"] if ref == "index" else ref
    result = json.loads((root / "blobs" / "sha256" / digest.split(":")[1]).read_text())
    if ref != "index" and os.environ["CASE"] == "wrong base":
        result["layers"][0]["digest"] = "sha256:" + "a" * 64
    print(json.dumps(result))
else:
    sys.exit("unexpected Docker invocation")
`), 0o700)
			mode := "attested"
			if tc.name == "full" {
				mode = "full"
			}
			script := filepath.Join(testenv.IstioSrc, "tools/docker-builder/release_pilot.py")
			cmd := exec.Command("python3", "-B", script, "pins.json", "provenance", artifact, revision, tag, mode, root)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"),
				"GOTOOLCHAIN=local", "ImageVersion="+runner, "CASE="+tc.name,
				"GITHUB_RUN_ID=1234", "GITHUB_RUN_ATTEMPT=1", "GITHUB_REF=refs/tags/1.31.5-drj.1-r.2",
				"GITHUB_WORKFLOW_REF=OWNER/REPO/.github/workflows/native-oci-build.yml@refs/tags/1.31.5-drj.1-r.2")
			out, err := cmd.CombinedOutput()
			proof, proofErr := os.ReadFile(filepath.Join(artifact, "release-provenance.json"))
			if tc.finding != "" {
				if err == nil || !strings.Contains(string(out), tc.finding) || !os.IsNotExist(proofErr) {
					t.Fatalf("wanted failure before recording provenance %q: %v %v %s", tc.finding, err, proofErr, out)
				}
			} else if err != nil || proofErr != nil || !strings.Contains(string(proof), `"mode": "`+mode+`"`) ||
				!strings.Contains(string(proof), `"series_sha256": "`+fmt.Sprintf("%x", sha256.Sum256([]byte("source fixture\n")))+`"`) {
				t.Fatalf("incomplete provenance: %v %v %s %s", err, proofErr, out, proof)
			}
		})
	}
}
