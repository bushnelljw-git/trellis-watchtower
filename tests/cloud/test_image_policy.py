"""cloud/Dockerfile's pins, read statically (no Docker).

`make cloud-image-check` builds and runs the image; this holds what makes the build reproducible and fetched only by
hash on every `make check`: every base pinned by digest, Grafana's source by its commit, its modules by its own
go.sum (-mod=readonly, no toolchain download) and the ones it raises (x/net and what it lifts) by their pinned go.sum
lines, the Alpine packages by sha256 and installed with no repository, the rebuilt binaries' module list held to the official one's but
for the raised lines and one build setting, and no build argument.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "cloud" / "Dockerfile"
#: Grafana's public v12.4.17 release commit (git ls-remote: refs/tags/v12.4.17^{}).
GRAFANA_COMMIT = "c1c85d258f7d85a095c7d7321e04ad8c54988789"
#: The Alpine 3.24 packages installed over the base's (tpa-platform's builds 4122c0b2, b5453d1f and ef0194fb, and production
#: window 48 for openssl, moved to 3.5.10-r0 on 2026-12-04), each fetched for both architectures by its sha256 from
#: Alpine's own repository.
PACKAGES = ("zlib-1.4-r0", "musl-1.2.6-r3", "musl-utils-1.2.6-r3", "brotli-libs-1.2.1-r0",
            "curl-8.23.0-r0", "libcurl-8.23.0-r0", "libssl3-3.5.10-r0", "libcrypto3-3.5.10-r0")
ARCHES = ("x86_64", "aarch64")
#: busybox (build 92e6a0fd, then CVE-2026-38753 and CVE-2026-38754) for x86_64 alone, the one that ships: on 2026-12-17
#: Alpine had 1.37.0-r34 for it and not yet for aarch64, whose builds keep the base's.
BUSYBOX = ("busybox", "busybox-binsh", "ssl_client")
BUSYBOX_FIXED, BUSYBOX_BASE = "1.37.0-r34", "1.37.0-r31"
FETCHED = sorted([(arch, package) for arch in ARCHES for package in PACKAGES]
                 + [("x86_64", f"{name}-{BUSYBOX_FIXED}") for name in BUSYBOX])
#: The modules raised in grafana: x/net (CVE-2026-97044 and CVE-2026-97047, fixed in v0.64.0) and the seven it lifts.
#: Each one's version in the official binaries (None: in none of them), the raised one, and the raised one's go.sum
#: hashes as sum.golang.org lists them (its zip, then its go.mod).
RAISED = {
    "golang.org/x/net": (
        "v0.62.0", "v0.64.0", "h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=",
        "h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc="),
    "golang.org/x/crypto": (
        "v0.58.0", "v0.60.0", "h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=",
        "h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U="),
    "golang.org/x/sync": (
        "v0.24.0", "v0.25.0", "h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs=",
        "h1:sUUOizhqBxiL6pEWpqNLUiaJn1ShEbZ6BBqskPbjZm0="),
    "golang.org/x/sys": (
        "v0.49.0", "v0.50.0", "h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=",
        "h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og="),
    "golang.org/x/term": (
        "v0.47.0", "v0.48.0", "h1:G6UU1eiSB8nl3DzeUGt7Mg+2SctI8tPS6Z5/mBt6cOk=",
        "h1:BRDLHCZr2SUjIeBHHpRyQeC9xzSAVbzY2rvKgafnHf4="),
    "golang.org/x/text": (
        "v0.43.0", "v0.44.0", "h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=",
        "h1:S4FR1waQ9LbjQTls97SyRjDaUUVkaM+cXwwuG/G+MwY="),
    "golang.org/x/mod": (
        None, "v0.42.0", "h1:ICeL3t2L30ljSPHHxDnR4fqVcBt/zR2zJAb9juavmQg=",
        "h1:u5fzIrRInkL8MaO1cbRkUHT64v303YIT5KEqpNr7jRs="),
    "golang.org/x/tools": (
        "v0.51.0", "v0.52.0", "h1:ryxg4U63oaUYk7uOLTF37n43f4qgtGvqV4Ioit1BaEs=",
        "h1:ItcP5UNaVGG+Yc4eIYmaFLNJ4soEopkx5Y2d4lcEurs="),
}
#: What Go 1.27.5 records in a binary whose go.mod says go 1.26: the 1.26 defaults it keeps.
GODEBUG = "DefaultGODEBUG=tracebacklabels=0,x509sslcertoverrideplatform=0"

def instructions() -> list[tuple[str, str]]:
    """(INSTRUCTION, arguments) with continuation lines joined and comments dropped."""
    joined: list[str] = []
    pending = ""
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if not pending and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        joined.append(pending + line)
        pending = ""
    assert not pending
    return [(text.split(None, 1)[0].upper(), " ".join(text.split(None, 1)[1].split())) for text in joined]


def stages() -> dict[str, list[tuple[str, str]]]:
    """Each stage's instructions, by its name (the last, unnamed one is ``image``)."""
    named: dict[str, list[tuple[str, str]]] = {}
    current: list[tuple[str, str]] = []
    for name, args in instructions():
        if name == "FROM":
            current = [(name, args)]
            stage = re.search(r" AS ([a-z][a-z0-9-]*)$", args)
            named[stage.group(1) if stage else "image"] = current
        else:
            current.append((name, args))
    return named


class Pins(unittest.TestCase):
    def test_every_base_is_pinned_and_the_image_is_grafanas(self):
        seen: dict[str, str] = {}
        for name, args in instructions():
            if name != "FROM":
                continue
            base, _, stage = args.partition(" AS ")
            pinned = re.fullmatch(r"[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}", base)
            self.assertTrue(base == "scratch" or base in seen or pinned, f"FROM {args} is not pinned")
            if stage:
                seen[stage] = seen.get(base, base)
        self.assertEqual(stages()["image"][0][1], "grafana")
        self.assertRegex(seen["grafana"], r"^grafana/grafana:12\.4\.17@sha256:[0-9a-f]{64}$")
        self.assertRegex(seen["grafana-build"], r"^golang:1\.27\.5-alpine3\.24@sha256:[0-9a-f]{64}$")

    def test_every_fetch_carries_its_hash(self):
        adds = [args for name, args in instructions() if name == "ADD"]
        self.assertEqual(len(adds), 1 + len(FETCHED))
        for args in adds:
            self.assertRegex(args, r"^--checksum=(sha256:[0-9a-f]{64}|[0-9a-f]{40}) https://")
        self.assertIn(f"--checksum={GRAFANA_COMMIT} https://github.com/grafana/grafana.git#v12.4.17 /", adds)

    def test_each_package_for_its_architectures_from_alpine_324_main(self):
        adds = [args for name, args in stages()["zlib"] if name == "ADD"]
        fetched = []
        for args in adds:
            m = re.fullmatch(r"--checksum=sha256:[0-9a-f]{64} https://dl-cdn\.alpinelinux\.org/alpine/v3\.24/main/"
                             r"(x86_64|aarch64)/([a-z0-9._-]+)\.apk /\1/\2\.apk", args)
            self.assertIsNotNone(m, args)
            fetched.append(m.groups())
        self.assertEqual(sorted(fetched), FETCHED)
        self.assertEqual(len({args.split()[0] for args in adds}), len(adds), "two packages share a sha256")

    def test_the_start_checks_five_stages_by_name(self):
        # tpa-platform's scripts/image_start_check.sh stands in grafana-build only on exactly this shape.
        froms = [args for name, args in instructions() if name == "FROM"]
        self.assertEqual(len(froms), 5)
        self.assertEqual(sorted(stage for stage in stages() if stage != "image"),
                         ["grafana", "grafana-build", "grafana-source", "zlib"])
        self.assertEqual(froms[-1], "grafana")

    def test_no_build_argument(self):
        self.assertNotIn("ARG", [name for name, _ in instructions()])


class GrafanaBuild(unittest.TestCase):
    def setUp(self):
        steps = stages()["grafana-build"]
        self.env = next(args for name, args in steps if name == "ENV")
        self.run = next(args for name, args in steps if name == "RUN")

    def test_modules_only_from_grafanas_own_sums_and_the_pinned_go(self):
        for setting in ("CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly",
                        "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org"):
            self.assertIn(setting, self.env.split())
        self.assertIn('test "$(go env GOVERSION)" = "go1.27.5";', self.run)
        # Nothing may resolve a module or skip a checksum: no go get, tidy or -mod=mod, no sum database bypass.
        text = DOCKERFILE.read_text(encoding="utf-8")
        for shortcut in ("-mod=mod", "go get", "go mod tidy", "GONOSUMDB", "GONOPROXY", "GOPRIVATE", "GOINSECURE",
                         "GOSUMDB=off", "GOFLAGS=-insecure"):
            self.assertNotIn(shortcut, text)

    def test_the_modules_raised_with_their_pinned_sums(self):
        edit = "go mod edit " + " ".join(f"-require={path}@{new}" for path, (_, new, _, _) in RAISED.items()) + ";"
        self.assertIn(edit, self.run)
        self.assertEqual(self.run.count("go mod edit"), 1)
        sums = " ".join(f"'{path} {new} {zip_h1}' '{path} {new}/go.mod {mod_h1}'"
                        for path, (_, new, zip_h1, mod_h1) in RAISED.items())
        self.assertIn(f"printf '%s\\n' {sums} >> go.sum;", self.run)
        # Raised before anything is built.
        self.assertLess(self.run.index(">> go.sum;"), self.run.index("go build"))

    def test_built_as_grafanas_release_build_and_stamped_with_the_commit_built(self):
        self.assertIn('go build -buildvcs=false -trimpath -ldflags "$stamps"', self.run)
        self.assertIn(f"-X main.commit={GRAFANA_COMMIT}", self.run)
        self.assertIn("-X main.version=12.4.17", self.run)
        self.assertIn("for cmd in grafana grafana-server grafana-cli; do", self.run)

    def test_the_module_list_is_held_to_the_official_binarys(self):
        self.assertIn("COPY --from=grafana /usr/share/grafana/bin/ /w/official/",
                      [f"{name} {args}" for name, args in stages()["grafana-build"]])
        self.assertIn('cmp "/w/$cmd.official" "/w/$cmd.rebuilt";', self.run)
        self.assertIn('test "$(go version "/out/$cmd")" = "/out/$cmd: go1.27.5";', self.run)
        self.assertIn('go version -m "/out/$cmd" | sed 1d > "/w/$cmd.rebuilt";', self.run)

    def test_the_official_list_changes_by_the_raised_lines_and_the_go_defaults_alone(self):
        # Exactly one rewrite per raised module the binaries hold, from the official version and hash to the pinned
        # ones, then every line printed, and after -trimpath the one build setting the newer Go adds: the official
        # list as it is, but for those.
        program = " ".join(f'$3 == "{path}" && $4 == "{old}" {{ $4 = "{new}"; $5 = "{zip_h1}" }};'
                           for path, (old, new, zip_h1, _) in RAISED.items() if old)
        program += f' {{ print }}; $2 == "build" && $3 == "-trimpath=true" {{ print "", "build", "{GODEBUG}" }}'
        self.assertIn(f"""go version -m "/w/official/$cmd" | sed 1d | awk -F '\\t' -v OFS='\\t' ' {program}' """
                      '> "/w/$cmd.official";', self.run)


class Image(unittest.TestCase):
    def test_the_hashed_packages_alone_then_the_rebuilt_binaries(self):
        steps = stages()["image"]
        runs = [args for name, args in steps if name == "RUN"]
        self.assertTrue(runs[0].startswith("--mount=type=bind,from=zlib,target=/mnt/apk "))
        files = " ".join(f'"/mnt/apk/$arch/{package}.apk"' for package in PACKAGES)
        self.assertIn(f'apk --repositories-file=/dev/null add --no-cache {files} "$@";', runs[0])
        busybox = " ".join(f'"/mnt/apk/$arch/{name}-$busybox.apk"' for name in BUSYBOX)
        self.assertIn(f'arch="$(apk --print-arch)"; case "$arch" in x86_64) busybox={BUSYBOX_FIXED}; set -- {busybox} ;; '
                      f'aarch64) busybox={BUSYBOX_BASE}; set -- ;; *) echo "no pinned packages for $arch" >&2; exit 1 ;; '
                      'esac;', runs[0])
        self.assertEqual(runs[0].count("apk --repositories-file"), 1)
        self.assertNotRegex(" ".join(runs[1:]), r"\bapk\b")
        self.assertIn(("COPY", "--from=grafana-build /out/grafana /out/grafana-server /out/grafana-cli "
                               "/usr/share/grafana/bin/"), steps)

    def test_every_package_of_the_six_origins_is_the_fixed_one(self):
        # As the scan reads them: by origin (brotli for brotli-libs, openssl for libssl3 and libcrypto3, busybox for
        # busybox-binsh and ssl_client), from apk's installed database.
        run = [args for name, args in stages()["image"] if name == "RUN"][0]
        expected = " ".join(sorted(PACKAGES + tuple(f"{name}-$busybox" for name in BUSYBOX))) + " "
        self.assertIn("""test "$(awk -F: '/^P:/ { p = $2 }; /^V:/ { v = $2 }; /^o:(brotli|busybox|curl|musl|openssl|zlib)$/ """
                      """{ print p "-" v }' /lib/apk/db/installed | sort | tr '\\n' ' ')" = """
                      f'"{expected}"', run)
        self.assertTrue(run.endswith(f'= "{expected}"'))

    def test_runs_as_10001(self):
        names = [name for name, _ in stages()["image"]]
        self.assertEqual(names[-3:], ["USER", "EXPOSE", "ENTRYPOINT"])
        self.assertEqual(stages()["image"][-3][1], "10001:10001")


if __name__ == "__main__":
    unittest.main()
