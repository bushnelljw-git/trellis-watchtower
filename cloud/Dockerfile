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
# two raised below by the go.sum lines pinned there), and the Alpine packages by their sha256. No build argument and
# no secret.

# --- Grafana 12.4.14, as Grafana built it ---------------------------------------------------------------------------
#
# The image itself, its frontend, plugins and everything else, except the three Go binaries rebuilt below.
FROM grafana/grafana:12.4.14@sha256:ae509d9ae8c1021ca32ec370a9ca975d40165eda9fccd1e1102d317ff8787cd7 AS grafana

# --- Grafana's Go binaries, rebuilt with Go 1.26.11 and go-jose v4.1.6 ----------------------------------------------
#
# The official 12.4.14 image's grafana, grafana-server and grafana-cli carry github.com/go-jose/go-jose/v4 v4.1.4, which
# Container Scanning reports as HIGH (tpa-platform's build ef0194fb, 2026-10-29, on trellis-watchtower f6f79cb with
# Grafana 12.4.12; fixed in v4.1.6, the floor the deploy skill sets for every image). No Grafana 12.x release has the
# fix (12.4.12, 12.4.13 and 12.4.14 all pin v4.1.4; 13.3.0 and main pin v4.1.6, but are Go 1.27 and a new major). So
# the three are rebuilt here from Grafana's own v12.4.14 source, the way Grafana's release build makes them (`make
# build-go`: CGO off, -trimpath, -buildvcs=false, its -X stamps), with go-jose raised to v4.1.6, and copied over the
# official ones. The Go is 1.26.11, one patch past 12.4.14's official binaries (1.26.10): tpa-platform's Cloud Build
# 92e6a0fd (2026-12-05, trellis-watchtower ee36ef88) refused Go 1.26.10's standard library in them (package go,
# CVE-2026-97033 through CVE-2026-97041, one CRITICAL), all fixed in Go 1.26.11. (12.4.12's were 1.26.6, and 12.4.13's
# 1.26.9, which is why this rebuild began: Go's standard library findings of 2026-10-12, then kin-openapi v0.147.0 of
# 2026-10-24; 12.4.14 itself has kin-openapi v0.151.0 and jsonschema/v6 v6.0.3, so neither is raised any more.)
#
# github.com/openfga/openfga v1.18.3 (CVE-2026-137181, HIGH, fixed in v1.23.0; same build) stays, excepted in
# security/scan-exceptions.yaml: every Grafana release through 12.4.16 and 13.3.2 pins v1.18.3 (only main has v1.23.0),
# and raising it five minor versions here would pull in other modules, which the module-list check below refuses.
#
# The source: BuildKit fetches the v12.4.14 tag and refuses it unless it is commit 3c98af3b..., the public release
# commit (git ls-remote: refs/tags/v12.4.14^{}). Grafana's official binaries report the commit of its private mirror's
# release-12.4.14#patched branch (500a5450), so these are stamped with the public commit they were built from, and the
# build stamp is that commit's own time (2026-10-27T11:18:55Z).
#
# The modules: GOFLAGS=-mod=readonly, so every module is the version Grafana's go.mod and go.work name (but go-jose),
# and each download is checked against go.sum and go.work.sum at that commit and the two lines pinned below; nothing
# else may add or change one. The RUN then requires each rebuilt binary's module list and build settings (`go version
# -m`, all but its first line, which names the file and its Go) to be the official binary's exactly, but for go-jose's
# one line, so the only differences are the Go patch level (1.26.11 for 1.26.10 today), the stamps and that module.
# The module and build caches (some 3 GB and 5 GB) are emptied in the same RUN, so the stage keeps only the three
# binaries.
#
# grafana/tempo (two HIGH findings, CVE-2026-21728 and CVE-2026-28377) stays: Grafana pins it at one main-branch
# commit of 2026-04-27, in every release through 13.3.0, and its fixes are already in that commit; see
# security/scan-exceptions.yaml.
FROM scratch AS grafana-source
ADD --checksum=3c98af3ba0773ad12a8a54b1faec7dc62d8d6725 https://github.com/grafana/grafana.git#v12.4.14 /

FROM golang:1.26.11-alpine3.24@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS grafana-build
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly \
    GOPROXY=https://proxy.golang.org \
    GOSUMDB=sum.golang.org
COPY --from=grafana-source / /w/grafana/
COPY --from=grafana /usr/share/grafana/bin/ /w/official/
WORKDIR /w/grafana
RUN set -eu; \
    test "$(go env GOVERSION)" = "go1.26.11"; \
    go mod edit -require=github.com/go-jose/go-jose/v4@v4.1.6; \
    printf '%s\n' \
      'github.com/go-jose/go-jose/v4 v4.1.6 h1:sNRkftxFJxwsILiQukqp5z83QBSmntVwmgRY7AqBDO4=' \
      'github.com/go-jose/go-jose/v4 v4.1.6/go.mod h1:x4oUasVrzR7071A4TnHLGSPpNOm2a21K9Kf04k1rs08=' \
      >> go.sum; \
    stamps="-X main.version=12.4.14 -X main.commit=3c98af3ba0773ad12a8a54b1faec7dc62d8d6725"; \
    stamps="$stamps -X main.buildBranch=v12.4.14 -X main.buildstamp=1793099935"; \
    for cmd in grafana grafana-server grafana-cli; do \
      go build -buildvcs=false -trimpath -ldflags "$stamps" -o "/out/$cmd" "./pkg/cmd/$cmd"; \
      test "$(go version "/out/$cmd")" = "/out/$cmd: go1.26.11"; \
      go version -m "/w/official/$cmd" | sed 1d | awk -F '\t' -v OFS='\t' ' \
        $3 == "github.com/go-jose/go-jose/v4" && $4 == "v4.1.4" { \
          $4 = "v4.1.6"; $5 = "h1:sNRkftxFJxwsILiQukqp5z83QBSmntVwmgRY7AqBDO4=" }; \
        { print }' > "/w/$cmd.official"; \
      go version -m "/out/$cmd" | sed 1d > "/w/$cmd.rebuilt"; \
      grep -qxF "$(printf '\tbuild\tCGO_ENABLED=0')" "/w/$cmd.rebuilt"; \
      cmp "/w/$cmd.official" "/w/$cmd.rebuilt"; \
    done; \
    test "$(/out/grafana -v)" = "grafana version 12.4.14"; \
    go clean -cache -modcache; \
    chmod 0555 /out/grafana /out/grafana-server /out/grafana-cli; \
    echo "grafana, grafana-server, grafana-cli: 12.4.14 (3c98af3b), go1.26.11, the official module list but" \
      "go-jose v4.1.6, checked"

# --- curl 8.23.0-r0, zlib 1.4-r0, musl 1.2.6-r3, brotli 1.2.1-r0, openssl 3.5.10-r0, busybox 1.37.0-r32 ----------------
#
# curl: tpa-platform's build ef0194fb (2026-10-29, trellis-watchtower f6f79cb, Grafana 12.4.12 on Alpine 3.24.2) was
# refused with 24 findings in curl (package curl, which also covers libcurl): 2 CRITICAL, 6 HIGH and 16 with no severity
# yet, all fixed in curl 8.23.0-r0 (Alpine 3.24 main). Grafana 12.4.14's own base is Alpine 3.24.3 and already ships
# curl and libcurl 8.23.0-r0, musl r3, zlib r1 and brotli-libs 1.2.1-r0, so the install below changes nothing in it
# today. It stays as the guard: the RUN requires exactly these versions of the five origins, so a base that regresses
# (or a Grafana release that falls behind Alpine again) fails this build here, not in Cloud Build.
#
# openssl 3.5.9-r1: production window 48 (2026-11-21, trellis-watchtower bb0eaeb) found the live image's four HIGH openssl
# findings at Alpine 3.5.9-r0, the base's (Grafana 12.4.14 on Alpine 3.24.3), and Container Analysis names the fix as
# 3.5.9-r1 (Alpine 3.24 main). The base installs two packages of the origin openssl, libssl3 and libcrypto3 (no openssl
# binary), so both are raised; until this, they were renewed exceptions in security/scan-exceptions.yaml, which now hold
# only for watchtower-synthetics' Debian base.
#
# openssl 3.5.10-r0 (2026-12-04): Alpine 3.24 main moved on to 3.5.10-r0 (OpenSSL 3.5.10 of 1 December 2026), and its
# index no longer offers 3.5.9-r1. Alpine's secdb lists CVE-2026-107493 and CVE-2026-124709 as fixed from 3.5.9-r2 and
# CVE-2026-84786 from 3.5.10-r0, and OpenSSL's 3.5.10 release notes name CVE-2026-35190 too, so this image carries none
# of the O355 openssl ids either; their exceptions also hold only for watchtower-synthetics' Debian base.
#
# busybox 1.37.0-r32 (2026-12-05): tpa-platform's Cloud Build 92e6a0fd (trellis-watchtower ee36ef88) refused
# CVE-2026-140044 (no severity yet, fix available) in the base's busybox 1.37.0-r31 (Alpine 3.24.3); Alpine 3.24 main
# has 1.37.0-r32. The base installs three packages of the origin busybox, busybox, busybox-binsh and ssl_client, so all
# three are raised.
#
# zlib 1.4-r0: tpa-platform's build of trellis-watchtower 1bc38361 passed the build, start check and push, then its policy
# step refused CVE-2026-4738 in zlib (no severity yet, fix available; a missing severity counts as a breach). Alpine 3.24
# main fixes it in zlib 1.4-r0 (secdb, in the repository since 2026-11-06; the base's Alpine 3.24.3 still has 1.3.2-r1).
#
# Before 12.4.14: the base's Alpine 3.24.2 had zlib 1.3.2-r0, and Container Scanning reports CVE-2026-85091 (HIGH) in it, fixed in
# 1.3.2-r1 (in Alpine 3.24's main repository since 2026-10-07; no Alpine or Grafana image carries it yet). The base
# keeps zlib for curl and apk. tpa-platform's build b5453d1f (2026-10-24, trellis-watchtower fe9302a) found two more,
# each with no severity yet, which its policy refuses as it refuses a CRITICAL: CVE-2026-107891 in musl 1.2.6-r2
# (packages musl and musl-utils), fixed in 1.2.6-r3 (Alpine 3.24 main, 2026-10-21), and CVE-2026-111497 in brotli
# 1.2.0-r1 (package brotli-libs, which libcurl links), fixed in 1.2.1-r0 (2026-10-22). Container Scanning names each by
# its origin, as /lib/apk/db/installed records it. Both architectures' packages, by sha256, from Alpine's own
# repository; the RUN below installs this machine's with no repository and no network (apk still checks each
# package's own signature against the base's Alpine keys), then requires every installed package of the five origins
# to be exactly the fixed one (curl and libcurl for the origin curl, libssl3 and libcrypto3 for the origin openssl,
# busybox, busybox-binsh and ssl_client for the origin busybox). The stage keeps its name, zlib: tpa-platform's start
# check (scripts/image_start_check.sh) holds this Dockerfile to exactly these five stages, by name.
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
ADD --checksum=sha256:5aa726009dd00e4b0f07cc78b8ed7310c02dd628e2cc093cd8d2af577538b88b \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-1.37.0-r32.apk /x86_64/busybox-1.37.0-r32.apk
ADD --checksum=sha256:eaeb4010d202044699cf0d58dcf4359bc05091d30cc32f1697daa984a7ec1d00 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/busybox-1.37.0-r32.apk /aarch64/busybox-1.37.0-r32.apk
ADD --checksum=sha256:d07c503fd58968b3246c37a03084f053e58aaa81e7317a89983e603e93c30b8b \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-binsh-1.37.0-r32.apk /x86_64/busybox-binsh-1.37.0-r32.apk
ADD --checksum=sha256:532756e34e7416f67a49a95823a37930657edb122b59c43f4c30488558ad52c5 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/busybox-binsh-1.37.0-r32.apk /aarch64/busybox-binsh-1.37.0-r32.apk
ADD --checksum=sha256:4e3079af6bfb7ff406283fca446100744543defdbae4baa61b1787028e4d7739 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ssl_client-1.37.0-r32.apk /x86_64/ssl_client-1.37.0-r32.apk
ADD --checksum=sha256:35ae2327d35ec12592ee3e46718dbcb42cac665ec16a1b0b430c331cd4628a97 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/ssl_client-1.37.0-r32.apk /aarch64/ssl_client-1.37.0-r32.apk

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
    apk --repositories-file=/dev/null add --no-cache "/mnt/apk/$arch/zlib-1.4-r0.apk" \
      "/mnt/apk/$arch/musl-1.2.6-r3.apk" "/mnt/apk/$arch/musl-utils-1.2.6-r3.apk" \
      "/mnt/apk/$arch/brotli-libs-1.2.1-r0.apk" "/mnt/apk/$arch/curl-8.23.0-r0.apk" \
      "/mnt/apk/$arch/libcurl-8.23.0-r0.apk" "/mnt/apk/$arch/libssl3-3.5.10-r0.apk" \
      "/mnt/apk/$arch/libcrypto3-3.5.10-r0.apk" "/mnt/apk/$arch/busybox-1.37.0-r32.apk" \
      "/mnt/apk/$arch/busybox-binsh-1.37.0-r32.apk" "/mnt/apk/$arch/ssl_client-1.37.0-r32.apk"; \
    test "$(awk -F: '/^P:/ { p = $2 }; /^V:/ { v = $2 }; /^o:(brotli|busybox|curl|musl|openssl|zlib)$/ { print p "-" v }' \
      /lib/apk/db/installed | sort | tr '\n' ' ')" \
      = "brotli-libs-1.2.1-r0 busybox-1.37.0-r32 busybox-binsh-1.37.0-r32 curl-8.23.0-r0 libcrypto3-3.5.10-r0 libcurl-8.23.0-r0 libssl3-3.5.10-r0 musl-1.2.6-r3 musl-utils-1.2.6-r3 ssl_client-1.37.0-r32 zlib-1.4-r0 "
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
