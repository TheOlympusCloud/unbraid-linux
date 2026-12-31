#!/bin/bash
# Builds dist/unbraid_<version>-<revision>_amd64.deb (Debian 13+, Ubuntu 24.04+ and their derivatives) and dist/arch/ (a
# PKGBUILD and the tree it packages, for Arch and its derivatives). The app is one native program (app/); the engine is
# built by engine/build.sh. Both packages hold the same files.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' app/Cargo.toml | head -1)
# The packages' own revision: raised when the packages change without a new app version, so earlier installs upgrade.
PKGREL=1
DIST=$ROOT/dist
# dpkg-deb stores this time in the .deb, so a build of the same commit gives the same file.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH
[ -x engine/out/unbraid-engine ] || engine/build.sh
command -v cargo >/dev/null || export PATH="$HOME/.cargo/bin:$PATH"
for t in cargo-audit cargo-auditable; do
  command -v $t >/dev/null || { echo "needs $t: cargo install --locked cargo-audit@0.23.0 cargo-auditable@0.7.7"; exit 1; }
done
# Every crate in Cargo.lock against the RustSec database: an advisory not reviewed in app/.cargo/audit.toml stops the
# build, as govulncheck does for the engine. The binary then carries its crate list, for audits of what shipped.
(cd app && cargo audit --deny warnings -q)
# The binary names no folder of the computer it was built on, so a build of the same commit elsewhere gives the same
# file: the target folder and cargo's own (the crates' sources) get fixed names in every crate's paths.
# Cargo runs in app/, so a relative CARGO_TARGET_DIR is one from there.
TARGET=$(cd app && realpath -m "${CARGO_TARGET_DIR:-target}")
CARGO_DIR=$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")
# shellcheck disable=SC2086 # RUSTFLAGS is split on spaces, as cargo does
FLAGS=${CARGO_ENCODED_RUSTFLAGS:-$(echo ${RUSTFLAGS:-} | tr ' ' '\037')}
(cd app && CARGO_ENCODED_RUSTFLAGS="${FLAGS:+$FLAGS$'\037'}--remap-path-prefix=$TARGET=/build"$'\037'"--remap-path-prefix=$CARGO_DIR=/cargo" \
  cargo auditable build --release --locked -q)
for d in "$TARGET" "$CARGO_DIR" "$HOME"; do
  ! grep -qaF "$d/" "$TARGET/release/unbraid" || { echo "the app's binary names $d"; exit 1; }
done
# The files both packages install, under $1.
stage() {
  local r=$1
  rm -rf "$r" && mkdir -p "$r/usr/lib/unbraid/bin" "$r/usr/bin"
  # The app is one native program; the engine recognises it by this path, so it stays where the launcher was.
  install -m755 "$TARGET/release/unbraid" "$r/usr/lib/unbraid/bin/unbraid"
  install -m755 engine/out/unbraid-engine "$r/usr/lib/unbraid/unbraid-engine"
  ln -s ../lib/unbraid/bin/unbraid "$r/usr/bin/unbraid"
  install -Dm644 packaging/files/unbraid-engine.service "$r/usr/lib/systemd/system/unbraid-engine.service"
  install -Dm644 packaging/files/app.unbraid.engine.policy "$r/usr/share/polkit-1/actions/app.unbraid.engine.policy"
  install -Dm644 packaging/files/unbraid.desktop "$r/usr/share/applications/unbraid.desktop"
  install -Dm644 app/ui/unbraid.svg "$r/usr/share/icons/hicolor/scalable/apps/unbraid.svg"
  install -Dm644 app/assets/intro/intro.webm "$r/usr/share/unbraid/intro.webm"
  install -Dm644 THIRD-PARTY.md "$r/usr/share/unbraid/THIRD-PARTY.md"
  # The command line's completions and manual pages, which the program makes from its own definitions.
  local bin="$TARGET/release/unbraid"
  mkdir -p "$r/usr/share/bash-completion/completions" "$r/usr/share/fish/vendor_completions.d" "$r/usr/share/man/man1"
  "$bin" completions bash > "$r/usr/share/bash-completion/completions/unbraid"
  "$bin" completions fish > "$r/usr/share/fish/vendor_completions.d/unbraid.fish"
  "$bin" man "$r/usr/share/man/man1"
  gzip -9n "$r"/usr/share/man/man1/*.1
  chmod 644 "$r/usr/share/bash-completion/completions/unbraid" "$r/usr/share/fish/vendor_completions.d/unbraid.fish" "$r"/usr/share/man/man1/*
}
# zsh's completions: each distribution looks in its own folder.
zsh() {
  install -Dm644 /dev/stdin "$1/_unbraid" < <("$TARGET/release/unbraid" completions zsh)
}

rm -rf "$DIST" && mkdir -p "$DIST"

D=$DIST/deb
stage "$D"
zsh "$D/usr/share/zsh/vendor-completions"
install -Dm644 packaging/debian/copyright "$D/usr/share/doc/unbraid/copyright"
mkdir -p "$D/DEBIAN"
sed -e "s/@VERSION@/$VERSION/" -e "s/@PKGREL@/$PKGREL/" -e "s/@SIZE@/$(du -sk "$D" | cut -f1)/" packaging/debian/control > "$D/DEBIAN/control"
install -m755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$D/DEBIAN/"
fakeroot dpkg-deb -Zxz --build --root-owner-group "$D" "$DIST/unbraid_${VERSION}-${PKGREL}_amd64.deb" >/dev/null
rm -rf "$D"

A=$DIST/arch
stage "$A/stage"
zsh "$A/stage/usr/share/zsh/site-functions"
install -Dm644 LICENSE "$A/stage/usr/share/licenses/unbraid/LICENSE"
tar -C "$A/stage" --owner=0 --group=0 -czf "$A/unbraid-$VERSION-x86_64.tar.gz" usr
rm -rf "$A/stage"
sed -e "s/@VERSION@/$VERSION/" -e "s/@PKGREL@/$PKGREL/" -e "s/@SHA256@/$(cd "$A" && sha256sum "unbraid-$VERSION-x86_64.tar.gz" | cut -d' ' -f1)/" packaging/arch/PKGBUILD > "$A/PKGBUILD"
cp packaging/arch/unbraid.install "$A/"
(cd "$DIST" && ls -l ./*.deb arch/)
