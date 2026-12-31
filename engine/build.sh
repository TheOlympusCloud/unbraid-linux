#!/bin/bash
# Reproducible build of engine/out/unbraid-engine: sing-box v1.14.7's Linux daemon (experimental/boxdd) with unbraid's
# patches, the same build tags as the Android engine, and the daemon renamed so it never collides with a stock one.
# The patches are the Android app's own (engine/patches/upstream, taken unmodified as a set) with this app's on top. Those
# named sing-box-* are for sing-box, the others for the module they are named after.
# `engine/build.sh test` also runs the tests the patches bring, and builds the CLI the upstream unit tests check configs with.
# `engine/build.sh source FILE.tar.xz` writes the engine's complete source for a release instead (below).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The source tarball's path, as given from where the script started.
[ "${1:-}" != source ] || OUT=$(realpath -m "${2:?usage: engine/build.sh source FILE.tar.xz}")
WORK=$(realpath -m "${WORK:-$HOME/.cache/unbraid-engine}")
ARCH=${GOARCH:-amd64}
mkdir -p "$WORK" && cd "$WORK"
[ -d sing-box ] || git clone -q --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box.git
cd sing-box
# Pinned: v1.14.7 = 36c518d82febfc36a2ce65ab5557ab14948e9afa. A checkout left by an older pin moves to it.
PIN=36c518d82febfc36a2ce65ab5557ab14948e9afa
[ "$(git rev-parse HEAD)" = $PIN ] || git fetch -q --depth 1 origin tag v1.14.7
git checkout -q -f $PIN && git clean -qfd
[ "$(git rev-parse HEAD)" = $PIN ] || { echo "sing-box checkout is not v1.14.7"; exit 1; }
# go1.26.12: upstream builds 1.14.7 with go1.26.11; .12 fixed GO-2026-7037/7039/7049/7051/7052 (net/http, mime/multipart).
export GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH
TAGS=with_gvisor,with_wireguard,with_utls,with_tailscale,ts_omit_logtail,ts_omit_cachenetmap,ts_omit_ssh,ts_omit_drive,ts_omit_taildrop,ts_omit_webclient,ts_omit_doctor,ts_omit_capture,ts_omit_kube,ts_omit_aws,ts_omit_synology,ts_omit_bird,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0
LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=1.14.7 -X github.com/netbirdio/netbird/version.version=0.86.0 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="
# Patches the sing-box tree in the current folder, and the modules the Android app patches too: copies of them in
# .unbraid-src/, which go.mod then points to.
patch_tree() {
  git apply "$ROOT"/engine/patches/upstream/sing-box-*.patch "$ROOT"/engine/patches/sing-box-*.patch
  rm -rf .unbraid-src && mkdir .unbraid-src
  # NetBird brings modules of its own into go.mod: their checksums are recorded as they are needed.
  export GOFLAGS=-mod=mod
  local name
  for name in sing-tun gvisor wireguard-go tailscale; do patch_module "github.com/sagernet/$name" "$name"; done
  # NetBird's client, for the NetBird endpoint. Its own replaces don't carry over to a module that requires it, so they
  # are repeated here; route53 1.6 is the release built for the libdns 1.x that sing-box uses. Rosenpass, which would
  # replace circl for the whole engine, is left out by the patch.
  go mod edit -require github.com/netbirdio/netbird@v0.86.0 -replace github.com/mailru/easyjson=github.com/netbirdio/easyjson@v0.9.0
  patch_module github.com/netbirdio/netbird netbird
  # NetBird's daemon.proto and sing-box's own are both proto package "daemon" and both define daemon.LogLevel: Go's
  # protobuf stops the engine as it starts. NetBird's gets a name of the same length, so the compiled-in description
  # needs no other change. The service it describes is never run here.
  local proto=.unbraid-src/netbird/client/proto
  [ "$(grep -oF '\x12\x06daemon\x1a' $proto/daemon.pb.go | wc -l)" = 1 ] || { echo "NetBird's daemon.proto no longer reads as expected"; exit 1; }
  sed -i 's/\\x12\\x06daemon\\x1a/\\x12\\x06netbrd\\x1a/; s/\.daemon\./.netbrd./g' $proto/daemon.pb.go
  sed -i 's|"/daemon\.|"/netbrd.|g; s/"daemon\.DaemonService"/"netbrd.DaemonService"/g' $proto/daemon_grpc.pb.go
  # pion/stun: GO-2026-6163, which NetBird can reach.
  go get github.com/netbirdio/netbird@v0.86.0 github.com/libdns/route53@v1.6.3 github.com/pion/stun/v3@v3.1.5
  patch_module github.com/netbirdio/wireguard-go netbird-wireguard-go # NetBird's own fork, apart from sing-box's
}
patch_module() { # MODULE NAME: NAME-*.patch, the Android app's and then this app's
  local dir=.unbraid-src/$2 patch
  go mod download "$1"
  cp -R "$(go list -m -f '{{.Dir}}' "$1")" "$dir"
  chmod -R u+w "$dir"
  for patch in "$ROOT/engine/patches/upstream/$2"-*.patch "$ROOT/engine/patches/$2"-*.patch; do
    # NAME-*.patch also matches a longer name's: netbird-wireguard-go's are not netbird's.
    case $patch in *\*.patch) continue ;; */netbird-wireguard-go-*) [ "$2" = netbird-wireguard-go ] || continue ;; esac
    git apply --directory="$dir" "$patch"
  done
  go mod edit -replace "$1=./$dir"
}
if [ "${1:-}" = source ]; then
  # The patched tree with every Go module it builds with (`go mod vendor`), so a release's source builds without
  # SagerNet's GitHub or the Go module proxy. Made apart from this checkout: a vendor/ here would change its builds.
  NAME=$(basename "$OUT" .tar.xz)
  S=$WORK/source/$NAME
  rm -rf "$WORK/source" && mkdir -p "$S/unbraid-patches"
  git archive $PIN | tar -xf - -C "$S"
  # Left out: cronet-go, Chromium's network stack as prebuilt libraries for 29 platforms (1.6 GB), which only the naive
  # outbound uses. The engine is built without it, and the check below fails if that changes.
  # .unbraid-src goes too: vendor/ holds the patched code.
  # One command per line: in an && chain bash would go on after a patch that fails. The ceiling keeps git from taking
  # this folder for part of a repository WORK may be in, where it would skip every patch without an error.
  (
    export GIT_CEILING_DIRECTORIES="$WORK/source"
    cd "$S"
    patch_tree
    # vendor/ takes what any build tag asks for, so go.mod has to be complete first. NetBird's Rosenpass and server code
    # have imports that don't resolve here. -e goes on past them: the engine has neither, and the check below fails if it
    # misses anything.
    go mod tidy -e
    go mod vendor -e
    rm -r vendor/github.com/sagernet/cronet-go .unbraid-src
  )
  cp -r "$ROOT"/engine/patches/. "$S/unbraid-patches/"
  cat > "$S/UNBRAID.md" <<END
# unbraid's engine, its complete source

The source of \`unbraid-engine\`, the system service of unbraid for Linux
(https://github.com/TheOlympusCloud/unbraid-linux), from that repository's commit
$(git -C "$ROOT" rev-parse HEAD).

It is sing-box v1.14.7 (https://github.com/SagerNet/sing-box, commit $PIN), modified by
unbraid on $(git -C "$ROOT" log -1 --format=%cs): the patches in \`unbraid-patches/\` are applied here,
first those in \`upstream/\`, then the others. The \`sing-box-*\` ones are applied to this folder. The others are applied to
modules in \`vendor/\`: \`sing-tun-*\`, \`gvisor-*\`, \`wireguard-go-*\` and \`tailscale-*\` to those under
\`github.com/sagernet/\`, \`netbird-wireguard-go-*\` to \`github.com/netbirdio/wireguard-go\`, and the other \`netbird-*\` ones
to \`github.com/netbirdio/netbird\`. In NetBird, the protocol buffers package \`daemon\` is also renamed to \`netbrd\`, as
sing-box has one of that name.
\`vendor/\` holds every Go module it builds with, so it builds without a network. It leaves out cronet-go, prebuilt
libraries that only sing-box's naive outbound uses: this engine is built without that outbound. With Go 1.26.12:

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=vendor go build -trimpath -buildvcs=false \\
      -tags "$TAGS" \\
      -ldflags "$LDFLAGS" \\
      -o unbraid-engine ./experimental/boxdd

That engine links the same modules, at the same versions, as the released one, but isn't byte-identical to it: in
vendor mode Go leaves the modules' checksums (\`h1:\`) out of the build info it embeds, so the file is about 8 KB smaller.

sing-box is licensed under the GNU General Public License, version 3 or later (\`LICENSE\`). Each module in
\`vendor/\` comes with its own licence.
END
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git -C "$ROOT" log -1 --format=%ct)" \
    -C "$WORK/source" -cf - "$NAME" | xz -T1 > "$OUT.new"
  # The check: unpacked, it builds offline, with the same module versions as the engine in engine/out.
  mkdir "$WORK/source/check" && tar -xJf "$OUT.new" -C "$WORK/source/check"
  (cd "$WORK/source/check/$NAME" && GOFLAGS=-mod=vendor GOPROXY=off go build -o "$WORK/source/engine" -trimpath \
    -buildvcs=false -tags "$TAGS" -ldflags "$LDFLAGS" ./experimental/boxdd)
  mods() { go version -m "$1" | awk '$1 == "dep" || $1 == "=>" { print $2, $3 }'; }
  [ ! -x "$ROOT/engine/out/unbraid-engine" ] || diff <(mods "$ROOT/engine/out/unbraid-engine") <(mods "$WORK/source/engine")
  mv "$OUT.new" "$OUT" && rm -rf "$WORK/source"
  ls -l "$OUT"
  exit 0
fi
patch_tree
if [ "${1:-}" = test ]; then
  # The app's client is made from a copy of the patch's service.
  cmp "$ROOT/app/proto/boxdd/unbraid_service.proto" experimental/boxdd/unbraid_service.proto
  # Every test the patches bring or change, in the packages they bring it to, and sing-box's own for what they change.
  tests() { # MODULE PATCH...: the packages of MODULE these patches bring tests to
    local module=$1 names packages; shift
    names=$(sed -n 's/^\([+ ]\|@@.*@@ \)func \(Test[A-Za-z0-9_]*\)(.*/^\2$/p' "$@" | sort -u | paste -sd'|')
    mapfile -t packages < <(sed -n "s|^+++ b/\(.*\)/[^/]*_test\.go.*|$module/\1|p; s|^+++ b/[^/]*_test\.go.*|$module|p" "$@" |
      sort -u | grep -vx github.com/netbirdio/netbird/client/embed) # that one apart, below
    go test -tags "$TAGS" -ldflags "-checklinkname=0" -run "$names|STUN|Resolver|Fallback|Failover|LinuxPeer" "${packages[@]}"
  }
  tests github.com/sagernet/sing-box "$ROOT"/engine/patches/upstream/sing-box-*.patch "$ROOT"/engine/patches/sing-box-*.patch
  tests github.com/sagernet/sing-tun "$ROOT"/engine/patches/upstream/sing-tun-*.patch "$ROOT"/engine/patches/sing-tun-*.patch
  tests github.com/sagernet/gvisor "$ROOT"/engine/patches/upstream/gvisor-*.patch
  tests github.com/sagernet/wireguard-go "$ROOT"/engine/patches/upstream/wireguard-go-*.patch
  tests github.com/sagernet/tailscale "$ROOT"/engine/patches/upstream/tailscale-*.patch
  tests github.com/netbirdio/wireguard-go "$ROOT"/engine/patches/upstream/netbird-wireguard-go-*.patch
  tests github.com/netbirdio/netbird "$ROOT"/engine/patches/upstream/netbird-embed.patch "$ROOT"/engine/patches/netbird-*.patch
  # The tests of NetBird's client as a whole start its servers too, which don't build among sing-box's modules: they run
  # in NetBird's own, with the patched wireguard-go. One process each, as a client leaves state behind in its own. Their
  # database needs a C compiler.
  cp .unbraid-src/netbird/go.mod "$WORK/netbird-test.mod" && cp .unbraid-src/netbird/go.sum "$WORK/netbird-test.sum"
  (
    cd .unbraid-src/netbird/client/embed
    go mod edit -replace github.com/netbirdio/wireguard-go=../netbird-wireguard-go "$WORK/netbird-test.mod"
    CGO_ENABLED=1 go test -modfile="$WORK/netbird-test.mod" -c -o "$WORK/netbird-embed.test" .
    # shellcheck disable=SC2016 # for the inner bash
    "$WORK/netbird-embed.test" -test.list . | grep '^Test' | xargs -P 4 -I{} bash -c \
      'out=$("$0" -test.count=1 -test.run "^$1\$" 2>&1) && echo "ok  	$1" || { echo "$out"; echo "FAIL	$1"; exit 1; }' \
      "$WORK/netbird-embed.test" {}
  )
  rm "$WORK"/netbird-test.* "$WORK/netbird-embed.test"
  # The upstream unit tests' own `sing-box check` (KeyProvidersTest): the same patched engine as a plain CLI, never shipped.
  go build -o "$ROOT/engine/out/sing-box-cli" -trimpath -buildvcs=false -tags "$TAGS" -ldflags "-checklinkname=0 -s -w" ./cmd/sing-box
fi
mkdir -p "$ROOT/engine/out"
# Built beside the real binary and swapped only on success.
go build -o "$ROOT/engine/out/unbraid-engine.new" -trimpath -buildvcs=false -tags "$TAGS" -ldflags "$LDFLAGS" \
  ./experimental/boxdd
# No known vulnerability the engine's code can reach (Go's own database): the build stops on one. Source mode, which
# follows calls; binary mode also flags packages the engine doesn't link (x/crypto's openpgp).
GOBIN="$WORK/bin" GOOS='' GOARCH='' go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
"$WORK/bin/govulncheck" -tags "$TAGS" ./experimental/boxdd
mv "$ROOT/engine/out/unbraid-engine.new" "$ROOT/engine/out/unbraid-engine"
(cd "$ROOT/engine/out" && sha256sum unbraid-engine > unbraid-engine.sha256 && cat unbraid-engine.sha256)
"$ROOT/engine/notices.sh"
