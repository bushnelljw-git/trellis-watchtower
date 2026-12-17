# trellis-watchtower, production form: a stateless Grafana that reads Cloud Monitoring for the TPA app, crm, phi and
# call-centre projects, reached only through IAP on watch.${domain} (the owner ruled yes, 2026-10-11; the cloud half
# is tpa-platform's: see README.md).
#
# Build context is this directory (cloud/). tpa-platform's pipeline builds it from a trellis-watchtower commit pinned
# in releases/<id>.json and promotes it by digest; this repository holds no deploy identity.
#
# No plugins: GF_INSTALL_PLUGINS is never set, the plugin catalogue is off and Grafana 12's plugin preinstall is
# disabled in grafana.ini. Only the core stackdriver (Cloud Monitoring) datasource is used.
#
# Every base is pinned by digest, each a multi-platform index (linux/amd64 among its manifests), and everything
# fetched is pinned by its hash: Grafana's source by its commit, its Go modules by its own go.sum and go.work.sum (the
# ones raised below by the go.sum lines pinned there), and the Alpine packages by their sha256. No build argument and
# no secret.

# --- Grafana 12.4.17, as Grafana built it ---------------------------------------------------------------------------
#
# The image itself, its frontend, plugins and everything else, except the three Go binaries rebuilt below.
FROM grafana/grafana:12.4.17@sha256:dd99fc996790aa7d70afa503d81df867f5be799277f5b63386a3e94b6f17181b AS grafana

# --- Grafana's Go binaries, rebuilt with Go 1.27.5 and golang.org/x/net v0.64.0 --------------------------------------
#
# The official 12.4.17 image's grafana, grafana-server and grafana-cli are Go 1.26.11 builds with golang.org/x/net
# v0.62.0. tpa-platform's Cloud Build a9c7dfdf (2026-12-11, its own web image) refused Go 1.26.11 for CVE-2026-97044,
# CVE-2026-97047 to CVE-2026-97050 and CVE-2026-97053, which the scan counts as fixed from Go 1.27.5 (Go's own database
# says 1.26.12 for all but CVE-2026-97050, which it says never touched 1.26; the scan reported it against 1.26.11 all
# the same), and x/net v0.64.0 is where CVE-2026-97044 and CVE-2026-97047 are fixed in x/net too. No Grafana release
# has either fix (12.4.17 and 13.4.0, both of December 2026, are Go 1.26.11 and 1.27.4). So the three are rebuilt here
# from Grafana's own v12.4.17 source, the way Grafana's release build makes them (`make build-go`: CGO off, -trimpath,
# -buildvcs=false, its -X stamps), with x/net raised, and copied over the official ones. x/net v0.64.0 requires
# x/crypto v0.60.0, x/sys v0.50.0, x/term v0.48.0 and x/text v0.44.0, and x/text in turn x/sync v0.25.0, x/mod v0.42.0
# and x/tools v0.52.0: those seven move with it, each one minor version or two, and nothing else. 12.4.17 itself has
# go-jose v4 v4.1.6 and klauspost/compress v1.20.3 (CVE-2026-116591, fixed in v1.20.2), so neither is raised here.
#
# Grafana's go.mod says go 1.26.11, so Go 1.27.5 keeps Go 1.26's behaviour where 1.27 changed a default, and records it
# in each binary as DefaultGODEBUG: the one build setting the official binaries don't have.
#
# github.com/openfga/openfga v1.18.3 (CVE-2026-137181, HIGH, fixed in v1.23.0; Cloud Build 92e6a0fd, 2026-12-05) stays,
# excepted in security/scan-exceptions.yaml: every 12.4 release through 12.4.17 pins v1.18.3 (13.4.0 is the first
# release with v1.23.0, a new major), and raising it five minor versions here would pull in other modules, which the
# module-list check below refuses.
#
# The source: BuildKit fetches the v12.4.17 tag and refuses it unless it is commit c1c85d25..., the public release
# commit (git ls-remote: refs/tags/v12.4.17^{}). Grafana's official binaries report a commit of its private mirror's
# release branch, so these are stamped with the public commit they were built from, and the build stamp is that
# commit's own time (2026-12-08T15:02:42Z).
#
# The modules: GOFLAGS=-mod=readonly, so every module is the version Grafana's go.mod and go.work name (but the eight),
# and each download is checked against go.sum and go.work.sum at that commit and the lines pinned below (the go command
# adds to go.work.sum only the go.mod hashes the eight's own requirements need, each checked with sum.golang.org). The
# RUN then requires each rebuilt binary's module list and build settings (`go version -m`, all but its first line, which
# names the file and its Go) to be the official binary's exactly, but for the raised modules' lines and DefaultGODEBUG.
# x/mod is in no binary, so it has no line to change. The module and build caches (some 3 GB and 5 GB) are emptied in
# the same RUN, so the stage keeps only the three binaries.
#
# grafana/tempo (two HIGH findings, CVE-2026-21728 and CVE-2026-28377) stays: Grafana pins it at one main-branch
# commit of 2026-04-27, in every release through 13.4.0, and its fixes are already in that commit; see
# security/scan-exceptions.yaml.
FROM scratch AS grafana-source
ADD --checksum=c1c85d258f7d85a095c7d7321e04ad8c54988789 https://github.com/grafana/grafana.git#v12.4.17 /

FROM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS grafana-build
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly \
    GOPROXY=https://proxy.golang.org \
    GOSUMDB=sum.golang.org
COPY --from=grafana-source / /w/grafana/
COPY --from=grafana /usr/share/grafana/bin/ /w/official/
WORKDIR /w/grafana
RUN set -eu; \
    test "$(go env GOVERSION)" = "go1.27.5"; \
    go mod edit \
      -require=golang.org/x/net@v0.64.0 -require=golang.org/x/crypto@v0.60.0 \
      -require=golang.org/x/sync@v0.25.0 -require=golang.org/x/sys@v0.50.0 \
      -require=golang.org/x/term@v0.48.0 -require=golang.org/x/text@v0.44.0 \
      -require=golang.org/x/mod@v0.42.0 -require=golang.org/x/tools@v0.52.0; \
    printf '%s\n' \
      'golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=' \
      'golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=' \
      'golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=' \
      'golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=' \
      'golang.org/x/sync v0.25.0 h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs=' \
      'golang.org/x/sync v0.25.0/go.mod h1:sUUOizhqBxiL6pEWpqNLUiaJn1ShEbZ6BBqskPbjZm0=' \
      'golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=' \
      'golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=' \
      'golang.org/x/term v0.48.0 h1:G6UU1eiSB8nl3DzeUGt7Mg+2SctI8tPS6Z5/mBt6cOk=' \
      'golang.org/x/term v0.48.0/go.mod h1:BRDLHCZr2SUjIeBHHpRyQeC9xzSAVbzY2rvKgafnHf4=' \
      'golang.org/x/text v0.44.0 h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=' \
      'golang.org/x/text v0.44.0/go.mod h1:S4FR1waQ9LbjQTls97SyRjDaUUVkaM+cXwwuG/G+MwY=' \
      'golang.org/x/mod v0.42.0 h1:ICeL3t2L30ljSPHHxDnR4fqVcBt/zR2zJAb9juavmQg=' \
      'golang.org/x/mod v0.42.0/go.mod h1:u5fzIrRInkL8MaO1cbRkUHT64v303YIT5KEqpNr7jRs=' \
      'golang.org/x/tools v0.52.0 h1:ryxg4U63oaUYk7uOLTF37n43f4qgtGvqV4Ioit1BaEs=' \
      'golang.org/x/tools v0.52.0/go.mod h1:ItcP5UNaVGG+Yc4eIYmaFLNJ4soEopkx5Y2d4lcEurs=' \
      >> go.sum; \
    stamps="-X main.version=12.4.17 -X main.commit=c1c85d258f7d85a095c7d7321e04ad8c54988789"; \
    stamps="$stamps -X main.buildBranch=v12.4.17 -X main.buildstamp=1796742162"; \
    for cmd in grafana grafana-server grafana-cli; do \
      go build -buildvcs=false -trimpath -ldflags "$stamps" -o "/out/$cmd" "./pkg/cmd/$cmd"; \
      test "$(go version "/out/$cmd")" = "/out/$cmd: go1.27.5"; \
      go version -m "/w/official/$cmd" | sed 1d | awk -F '\t' -v OFS='\t' ' \
        $3 == "golang.org/x/net" && $4 == "v0.62.0" { \
          $4 = "v0.64.0"; $5 = "h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=" }; \
        $3 == "golang.org/x/crypto" && $4 == "v0.58.0" { \
          $4 = "v0.60.0"; $5 = "h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=" }; \
        $3 == "golang.org/x/sync" && $4 == "v0.24.0" { \
          $4 = "v0.25.0"; $5 = "h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs=" }; \
        $3 == "golang.org/x/sys" && $4 == "v0.49.0" { \
          $4 = "v0.50.0"; $5 = "h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=" }; \
        $3 == "golang.org/x/term" && $4 == "v0.47.0" { \
          $4 = "v0.48.0"; $5 = "h1:G6UU1eiSB8nl3DzeUGt7Mg+2SctI8tPS6Z5/mBt6cOk=" }; \
        $3 == "golang.org/x/text" && $4 == "v0.43.0" { \
          $4 = "v0.44.0"; $5 = "h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=" }; \
        $3 == "golang.org/x/tools" && $4 == "v0.51.0" { \
          $4 = "v0.52.0"; $5 = "h1:ryxg4U63oaUYk7uOLTF37n43f4qgtGvqV4Ioit1BaEs=" }; \
        { print }; \
        $2 == "build" && $3 == "-trimpath=true" { \
          print "", "build", "DefaultGODEBUG=tracebacklabels=0,x509sslcertoverrideplatform=0" }' \
        > "/w/$cmd.official"; \
      go version -m "/out/$cmd" | sed 1d > "/w/$cmd.rebuilt"; \
      grep -qxF "$(printf '\tbuild\tCGO_ENABLED=0')" "/w/$cmd.rebuilt"; \
      cmp "/w/$cmd.official" "/w/$cmd.rebuilt"; \
    done; \
    test "$(/out/grafana -v)" = "grafana version 12.4.17"; \
    go clean -cache -modcache; \
    chmod 0555 /out/grafana /out/grafana-server /out/grafana-cli; \
    echo "grafana, grafana-server, grafana-cli: 12.4.17 (c1c85d25), go1.27.5, the official module list but" \
      "x/net v0.64.0 and the seven golang.org/x modules it lifts, checked"

# --- curl 8.23.0-r0, zlib 1.4-r0, musl 1.2.6-r3, brotli 1.2.1-r0, openssl 3.5.10-r0, busybox 1.37.0-r34 ----------------
#
# Alpine 3.24's fixes the scan has refused this image for, whichever of them the base carries: the RUN below requires
# exactly these versions of the six origins, so a base that falls behind Alpine fails the build here, not in Cloud
# Build. Grafana 12.4.17 is on Alpine 3.24.4, which already has curl, musl and brotli at these versions and is behind on
# the other three.
#
# * curl and libcurl 8.23.0-r0: 24 findings, build ef0194fb (2026-10-29).
# * musl and musl-utils 1.2.6-r3 (CVE-2026-107891) and brotli-libs 1.2.1-r0 (CVE-2026-111497): build b5453d1f
#   (2026-10-24).
# * zlib 1.4-r0: CVE-2026-4738, which the policy step refused trellis-watchtower 1bc38361 for (the base has 1.3.2-r1).
# * libssl3 and libcrypto3 3.5.10-r0 (the origin openssl; there is no openssl binary): the four HIGH findings of
#   production window 48 (2026-11-21), O355's three, and CVE-2026-84785, 84786, 107494, 120666 and 121482 (Alpine's
#   secdb). The base has 3.5.9-r0.
# * busybox, busybox-binsh and ssl_client 1.37.0-r34 (the origin busybox): CVE-2026-140044, build 92e6a0fd (2026-12-05),
#   fixed in r32, then CVE-2026-38754 (r33) and CVE-2026-38753 (r34). The base has r31. Alpine published r34 for x86_64
#   on 2026-12-16 and for aarch64 not yet, and takes a superseded package off its servers within the day, so a pin on
#   aarch64's r32 would soon fail every build, the cloud's too (BuildKit fetches every ADD here). So x86_64, the only
#   one that ships, has r34, and an aarch64 build (this repository's check on a Mac) keeps the base's r31. Pin
#   aarch64's beside it once Alpine has it.
#
# Both architectures' packages, by sha256, from Alpine's own repository; the RUN below installs this machine's with no
# repository and no network (apk still checks each package's own signature against the base's Alpine keys), then
# requires every installed package of the six origins to be exactly the one named (the scan names each by its origin, as
# /lib/apk/db/installed records it). A pin Alpine has superseded fails at its ADD: take the new version and its sha256.
# The stage keeps its name, zlib: tpa-platform's start check (scripts/image_start_check.sh) holds this Dockerfile to
# exactly these five stages, by name.
FROM scratch AS zlib
ADD --checksum=sha256:7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/zlib-1.4-r0.apk /x86_64/zlib-1.4-r0.apk
ADD --checksum=sha256:d3e30d012a3445222b0b4a28f1d4d97ce67387f8b48561921111696da174f0de \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/zlib-1.4-r0.apk /aarch64/zlib-1.4-r0.apk
ADD --checksum=sha256:e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/musl-1.2.6-r3.apk /x86_64/musl-1.2.6-r3.apk
ADD --checksum=sha256:2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/musl-1.2.6-r3.apk /aarch64/musl-1.2.6-r3.apk
ADD --checksum=sha256:47263d05842c5e12d01e0369e5b5bea51733323501c00ca21968a5102de137ca \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/musl-utils-1.2.6-r3.apk /x86_64/musl-utils-1.2.6-r3.apk
ADD --checksum=sha256:bb460bdc009e88989bd5adca8a7c8298c339cba99da11c6196c818e042fbaf49 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/musl-utils-1.2.6-r3.apk /aarch64/musl-utils-1.2.6-r3.apk
ADD --checksum=sha256:62a7e37e43bbfc1f8525a00ad2125fd5897135dc93b849733884cb78ffd8e26c \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/brotli-libs-1.2.1-r0.apk /x86_64/brotli-libs-1.2.1-r0.apk
ADD --checksum=sha256:f802b9d5a329c216f02e73607cb8f662c434767e41686367ac0afcf6d0d45d64 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/brotli-libs-1.2.1-r0.apk /aarch64/brotli-libs-1.2.1-r0.apk
ADD --checksum=sha256:531ae298451a4c1c44f563fc3b2eedc2c1d7e0a26a33bdfc0efe6faaff6a5942 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/curl-8.23.0-r0.apk /x86_64/curl-8.23.0-r0.apk
ADD --checksum=sha256:3748c544ab475033cb028e415858b8a671ca7d43756e0149732c860588882ced \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/curl-8.23.0-r0.apk /aarch64/curl-8.23.0-r0.apk
ADD --checksum=sha256:1f70ca404818805a6465b615bbfe84ef861488a963d7e630108ebd7fbaa51665 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/libcurl-8.23.0-r0.apk /x86_64/libcurl-8.23.0-r0.apk
ADD --checksum=sha256:64ae89f6e5d318ed5209778232191806ce49644ce9e09540b7d7830a5330d127 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/libcurl-8.23.0-r0.apk /aarch64/libcurl-8.23.0-r0.apk
ADD --checksum=sha256:f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/libssl3-3.5.10-r0.apk /x86_64/libssl3-3.5.10-r0.apk
ADD --checksum=sha256:48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/libssl3-3.5.10-r0.apk /aarch64/libssl3-3.5.10-r0.apk
ADD --checksum=sha256:4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/libcrypto3-3.5.10-r0.apk /x86_64/libcrypto3-3.5.10-r0.apk
ADD --checksum=sha256:98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/libcrypto3-3.5.10-r0.apk /aarch64/libcrypto3-3.5.10-r0.apk
ADD --checksum=sha256:2e1cdc1b658f482e97ce8d58edea938e3673f6a2bea9055d12db7166948181ef \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-1.37.0-r34.apk /x86_64/busybox-1.37.0-r34.apk
ADD --checksum=sha256:75f91880569d1342c8a88fb053892e9b549eca0343dd87b9f121a40e7d8c0a88 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-binsh-1.37.0-r34.apk /x86_64/busybox-binsh-1.37.0-r34.apk
ADD --checksum=sha256:c597b511431c129f2e3b942560e345da52a7bfcb800dd89082b6a9b75224e66e \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ssl_client-1.37.0-r34.apk /x86_64/ssl_client-1.37.0-r34.apk

# --- the image -------------------------------------------------------------------------------------------------------
FROM grafana

# The image runs as 10001:10001, the uid and gid tpa-platform's shared builder requires of every image it builds
# (its canonical step refuses any other configured user), not the base's grafana user (472, in group root). That user
# has no passwd entry and needs none: Grafana reads no name for it, and run.sh sets HOME to GF_PATHS_HOME.
#
# Config, IAP's pinned keys, provisioning, the dashboards as committed and the entrypoint are root's and read-only: Grafana can change
# none of them. It writes exactly two places:
#   /var/lib/grafana   (GF_PATHS_DATA) 10001's own, 0700: the disposable sqlite, the plugins folder (empty: core
#                      plugins only) and the dashboards render-dashboards.sh writes there at start, with each query's
#                      project and this environment's settings;
#   /tmp               the base's 1777, unchanged: render-dashboards.sh's scratch folder (mktemp -d), removed again
#                      before Grafana starts.
# Everything else the base leaves world-writable (its logs folder, unused with console logging; the AWS credentials
# folder, unused; /var/tmp) is root's and closed here, so nothing else in the image is writable by 10001.
USER root
RUN --mount=type=bind,from=zlib,target=/mnt/apk \
    set -eu; \
    arch="$(apk --print-arch)"; \
    case "$arch" in \
      x86_64) busybox=1.37.0-r34; set -- "/mnt/apk/$arch/busybox-$busybox.apk" \
        "/mnt/apk/$arch/busybox-binsh-$busybox.apk" "/mnt/apk/$arch/ssl_client-$busybox.apk" ;; \
      aarch64) busybox=1.37.0-r31; set -- ;; \
      *) echo "no pinned packages for $arch" >&2; exit 1 ;; \
    esac; \
    apk --repositories-file=/dev/null add --no-cache "/mnt/apk/$arch/zlib-1.4-r0.apk" \
      "/mnt/apk/$arch/musl-1.2.6-r3.apk" "/mnt/apk/$arch/musl-utils-1.2.6-r3.apk" \
      "/mnt/apk/$arch/brotli-libs-1.2.1-r0.apk" "/mnt/apk/$arch/curl-8.23.0-r0.apk" \
      "/mnt/apk/$arch/libcurl-8.23.0-r0.apk" "/mnt/apk/$arch/libssl3-3.5.10-r0.apk" \
      "/mnt/apk/$arch/libcrypto3-3.5.10-r0.apk" "$@"; \
    test "$(awk -F: '/^P:/ { p = $2 }; /^V:/ { v = $2 }; /^o:(brotli|busybox|curl|musl|openssl|zlib)$/ { print p "-" v }' \
      /lib/apk/db/installed | sort | tr '\n' ' ')" \
      = "brotli-libs-1.2.1-r0 busybox-$busybox busybox-binsh-$busybox curl-8.23.0-r0 libcrypto3-3.5.10-r0 libcurl-8.23.0-r0 libssl3-3.5.10-r0 musl-1.2.6-r3 musl-utils-1.2.6-r3 ssl_client-$busybox zlib-1.4-r0 "
COPY --from=grafana-build /out/grafana /out/grafana-server /out/grafana-cli /usr/share/grafana/bin/
COPY grafana.ini /etc/grafana/grafana.ini
COPY iap_keys.json /etc/grafana/iap_keys.json
COPY provisioning/ /etc/grafana/provisioning/
COPY dashboards/*.json /etc/grafana/dashboards/
COPY dashboards/no-cc/*.json /etc/grafana/dashboards/no-cc/
COPY dashboards/production/*.json /etc/grafana/dashboards/production/
COPY render-dashboards.sh /usr/local/bin/render-dashboards
RUN chown -R root:root /etc/grafana /usr/local/bin/render-dashboards /var/log/grafana /usr/share/grafana/.aws \
 && chmod -R a-w,a+rX /etc/grafana \
 && chmod 0555 /usr/local/bin/render-dashboards /var/log/grafana /usr/share/grafana/.aws \
 && chmod 0755 /var/tmp \
 && chown -R 10001:10001 /var/lib/grafana \
 && chmod -R u=rwX,go= /var/lib/grafana

ENV GF_PATHS_CONFIG=/etc/grafana/grafana.ini \
    GF_PATHS_DATA=/var/lib/grafana \
    GF_PATHS_PLUGINS=/var/lib/grafana/plugins \
    GF_PATHS_PROVISIONING=/etc/grafana/provisioning \
    GF_INSTALL_PLUGINS=""

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/render-dashboards"]
