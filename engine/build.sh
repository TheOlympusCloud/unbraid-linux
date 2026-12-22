#!/bin/bash
# Reproducible build of engine/out/unbraid-engine: sing-box v1.14.7's Linux daemon (experimental/boxdd) with unbraid's
# patches, the same build tags as the Android engine, and the daemon renamed so it never collides with a stock one.
# The patches are the Android app's own (engine/patches/upstream, taken unmodified as a set) with this app's on top.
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
LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=1.14.7 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="
# Patches the sing-box tree in the current folder, and the two modules the Android app patches too: copies of them in
# .unbraid-src/, which go.mod then points to.
patch_tree() {
  local name dir patch
  git apply "$ROOT"/engine/patches/upstream/sing-box-*.patch "$ROOT"/engine/patches/sing-box-*.patch
  rm -rf .unbraid-src && mkdir .unbraid-src
  for name in sing-tun gvisor; do
    dir=.unbraid-src/$name
    go mod download "github.com/sagernet/$name"
    cp -R "$(go list -m -f '{{.Dir}}' "github.com/sagernet/$name")" "$dir"
    chmod -R u+w "$dir"
    for patch in "$ROOT/engine/patches/upstream/$name"-*.patch; do
      git apply --directory="$dir" "$patch"
    done
    go mod edit -replace "github.com/sagernet/$name=./$dir"
  done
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
    go mod vendor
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
first those in \`upstream/\`, then the others. The \`sing-tun-*\` and \`gvisor-*\` ones are applied to those modules in \`vendor/\`.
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
  # Every test the patches bring, in the packages they bring it to, and sing-box's own for what they change.
  tests() { # MODULE PATCH...: the packages of MODULE these patches bring tests to
    local module=$1 names packages; shift
    names=$(sed -n 's/^+func \(Test[A-Za-z0-9_]*\)(.*/^\1$/p' "$@" | paste -sd'|')
    mapfile -t packages < <(sed -n "s|^+++ b/\(.*\)/[^/]*_test\.go.*|$module/\1|p; s|^+++ b/[^/]*_test\.go.*|$module|p" "$@" | sort -u)
    go test -tags "$TAGS" -ldflags "-checklinkname=0" -run "$names|STUN|Resolver|Fallback|Failover|LinuxPeer" "${packages[@]}"
  }
  tests github.com/sagernet/sing-box "$ROOT"/engine/patches/upstream/sing-box-*.patch "$ROOT"/engine/patches/sing-box-*.patch
  tests github.com/sagernet/sing-tun "$ROOT"/engine/patches/upstream/sing-tun-*.patch
  tests github.com/sagernet/gvisor "$ROOT"/engine/patches/upstream/gvisor-*.patch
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
