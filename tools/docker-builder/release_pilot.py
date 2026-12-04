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

"""Verify release Pilot inputs and record the inspected output."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

from inspect_oci import inspect
from release_series import BASE, MANIFEST, require


ARCHES = ("amd64", "arm64")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_envoy(download, pins, output):
    checksums = "".join(f"{pins['platforms'][arch]['sha256']}  envoy-{arch}\n" for arch in ARCHES)
    require((download / "SHA256SUMS").read_text() == checksums,
            "release Envoy checksums differ from the reviewed pins")
    for arch in ARCHES:
        path = download / f"envoy-{arch}"
        pin = pins["platforms"][arch]
        require(sha256(path) == pin["sha256"], f"{arch} Envoy SHA-256 mismatch")
        with path.open("rb") as stream:
            header = stream.read(20)
        require(pin["elf_class"] == "ELF64" and len(header) == 20 and header[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<H", header, 18)[0] == pin["elf_machine"],
                f"{arch} Envoy ELF header mismatch")

    # Keep unverified paths outside the normal init inputs.
    for arch in ARCHES:
        dest = output / f"native-proxy-extracted-{arch}" / "usr/local/bin/envoy"
        dest.parent.mkdir(parents=True)
        (download / f"envoy-{arch}").rename(dest)
        dest.chmod(0o755)


def dependencies(pins):
    deps = {entry["name"]: entry["lastStableSHA"] for entry in json.loads(Path("istio.deps").read_text())}
    require(deps.get("PROXY_REPO_SHA") == pins["proxy_sha"], "release proxy pin mismatch")
    require(deps.get("ZTUNNEL_REPO_SHA") == pins["ztunnel_sha"], "release ztunnel pin mismatch")


def docker_base_layers(base):
    def manifest(ref):
        return json.loads(subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--raw", ref]))

    index = manifest(base)
    name = base.split("@")[0]
    layers = {}
    for arch in ARCHES:
        digests = [m["digest"] for m in index["manifests"]
                   if m.get("platform", {}).get("os") == "linux"
                   and m["platform"].get("architecture") == arch]
        require(len(digests) == 1, f"expected one pinned base manifest for linux/{arch}")
        layers[arch] = [layer["digest"] for layer in manifest(f"{name}@{digests[0]}")["layers"]]
    return layers


def provenance(artifact, pins, source, tag, mode, native_dir):
    require(re.fullmatch(r"[0-9a-f]{40}", source), "invalid Pilot source SHA")
    require(re.fullmatch(r"1\.31\.1-drj\.3-r\.[1-9][0-9]*-distroless", tag), "invalid Pilot artifact tag")
    dependencies(pins)
    runner = os.environ.get("ImageVersion")
    require(runner, "hosted runner ImageVersion is missing")
    github = {key: os.environ.get("GITHUB_" + key.upper())
              for key in ("run_id", "run_attempt", "ref", "workflow_ref")}
    require(all(github.values()), "hosted GitHub workflow metadata is missing")
    go = subprocess.check_output(["go", "env", "GOVERSION", "GOTOOLCHAIN"], text=True).splitlines()
    require(go == [pins["go"], "local"], "release Go toolchain mismatch")
    buildx = subprocess.check_output(["docker", "buildx", "version"], text=True).split()
    require(pins["buildx"] in buildx, "release buildx version mismatch")

    ins, report, _ = inspect(artifact, "release artifact", {
        "source": source, "tag": tag, "go": pins["go"],
    })
    require(not ins.findings, "\n".join(ins.findings))
    pilot = report["pilot"]
    base_layers = docker_base_layers(pins["distroless_base"])
    platforms = {}
    for child in pilot["children"]:
        arch = child["platform"].split("/")[1]
        base = base_layers[arch]
        require(base and child["layers"][:len(base)] == base, f"linux/{arch} Pilot base layers differ from the pin")
        platforms[child["platform"]] = {"manifest": child["manifest"], "base_layers": base}

    envoy = {"mode": mode, "proxy_sha": pins["proxy_sha"]}
    actual_envoy = {arch: sha256(native_dir / f"native-proxy-extracted-{arch}/usr/local/bin/envoy") for arch in ARCHES}
    if mode == "attested":
        require(all(actual_envoy[arch] == pins["envoy"]["platforms"][arch]["sha256"] for arch in ARCHES),
                "staged release Envoy changed after validation")
        envoy.update({"run": pins["envoy"]["run"], "run_head": BASE,
                      "index_digest": pins["envoy"]["index_digest"], "platforms": pins["envoy"]["platforms"]})
    else:
        envoy["platforms"] = {arch: {"sha256": digest} for arch, digest in actual_envoy.items()}
    document = {
        "source": source, "release_base": BASE, "series_sha256": sha256(Path(MANIFEST)),
        "tag": tag, "go": pins["go"], "buildx": pins["buildx"], "distroless_base": pins["distroless_base"],
        "runner_image_version": runner, "envoy": envoy, "ztunnel_sha": pins["ztunnel_sha"],
        "github": github,
        "pilot": {"index_digest": pilot["selected_index_digest"], "platforms": platforms},
    }
    (artifact / "release-provenance.json").write_text(json.dumps(document, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pins", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify-envoy")
    verify.add_argument("download", type=Path)
    verify.add_argument("output", type=Path)
    commands.add_parser("check-dependencies")
    record = commands.add_parser("provenance")
    record.add_argument("artifact", type=Path)
    record.add_argument("source")
    record.add_argument("tag")
    record.add_argument("mode", choices=("attested", "full"))
    record.add_argument("native_dir", type=Path)
    args = parser.parse_args()
    pins = json.loads(args.pins.read_text())
    if args.command == "verify-envoy":
        verify_envoy(args.download, pins["envoy"], args.output)
    elif args.command == "check-dependencies":
        dependencies(pins)
    else:
        provenance(args.artifact, pins, args.source, args.tag, args.mode, args.native_dir)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"release Pilot: {error}")
