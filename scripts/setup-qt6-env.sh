#!/usr/bin/env bash
# Provisions a self-contained Qt 6 + Kirigami (KF6) toolchain for building and
# testing sentry-ui on systems whose distribution doesn't ship them (e.g.
# Ubuntu 24.04). On Plasma 6 distributions just install the packages instead:
#   Arch:     qt6-base qt6-declarative kirigami (optional: qqc2-desktop-style)
#   Fedora:   qt6-qtbase-devel qt6-qtdeclarative-devel kf6-kirigami (optional: kf6-qqc2-desktop-style)
#   openSUSE: qt6-base-devel qt6-declarative-devel kf6-kirigami-devel (optional: kf6-qqc2-desktop-style)
# qqc2-desktop-style gives the app the Plasma look; without it (and always in
# this prefix, which doesn't see the distribution's copy) Kirigami's own style
# is used.
#
# Usage: scripts/setup-qt6-env.sh [prefix]   (default prefix: /opt/qt6)
# Then:  source <prefix>/env.sh && cargo build -p sentry-ui
set -euo pipefail
PREFIX=${1:-/opt/qt6}
QT_VERSION=${QT_VERSION:-6.12}
KIRIGAMI_TAG=${KIRIGAMI_TAG:-v6.24.0}
WORK=${WORK:-$(mktemp -d)}

MM="$WORK/micromamba"
if [[ ! -x "$MM/bin/micromamba" ]]; then
    mkdir -p "$MM"
    curl -fsSL -o "$MM/mm.tar.bz2" https://conda.anaconda.org/conda-forge/linux-64/micromamba-2.9.0-0.tar.bz2
    tar -xjf "$MM/mm.tar.bz2" -C "$MM" bin/micromamba
fi
export MAMBA_ROOT_PREFIX="$MM/root"
"$MM/bin/micromamba" create -y -q -p "$PREFIX" -c conda-forge \
    "qt6-main=$QT_VERSION" "extra-cmake-modules>=6.24" cmake ninja pkg-config \
    gxx_linux-64 gcc_linux-64 sysroot_linux-64 libxkbcommon

export PATH="$PREFIX/bin:$PATH"
export CC="$PREFIX/bin/x86_64-conda-linux-gnu-gcc" CXX="$PREFIX/bin/x86_64-conda-linux-gnu-g++"
if [[ ! -d "$PREFIX/lib/qt6/qml/org/kde/kirigami" ]]; then
    git clone -q --depth 1 --branch "$KIRIGAMI_TAG" https://github.com/KDE/kirigami "$WORK/kirigami"
    cmake -S "$WORK/kirigami" -B "$WORK/kirigami/build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_PREFIX_PATH="$PREFIX" -DCMAKE_INSTALL_PREFIX="$PREFIX" -DBUILD_TESTING=OFF
    cmake --build "$WORK/kirigami/build"
    cmake --install "$WORK/kirigami/build"
fi

# Breeze icons (Plasma provides them; elsewhere the app falls back to them).
if [[ ! -f "$PREFIX/share/icons/breeze/index.theme" ]]; then
    git clone -q --depth 1 --branch "$KIRIGAMI_TAG" https://github.com/KDE/breeze-icons "$WORK/breeze-icons"
    cmake -S "$WORK/breeze-icons" -B "$WORK/breeze-icons/build" -G Ninja -DCMAKE_PREFIX_PATH="$PREFIX" \
        -DCMAKE_INSTALL_PREFIX="$PREFIX" -DBUILD_TESTING=OFF -DWITH_ICON_GENERATION=OFF -DWITH_ICONS_LIBRARY=OFF
    cmake --build "$WORK/breeze-icons/build"
    cmake --install "$WORK/breeze-icons/build"
fi

cat > "$PREFIX/env.sh" <<ENV
export QMAKE=$PREFIX/bin/qmake6
export PATH=$PREFIX/bin:\$PATH
export CC=$PREFIX/bin/x86_64-conda-linux-gnu-gcc
export CXX=$PREFIX/bin/x86_64-conda-linux-gnu-g++
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$PREFIX/bin/x86_64-conda-linux-gnu-g++
export LD_LIBRARY_PATH=$PREFIX/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}
export QML_IMPORT_PATH=$PREFIX/lib/qt6/qml
export QT_PLUGIN_PATH=$PREFIX/lib/qt6/plugins
export LC_ALL=C.UTF-8
export XDG_DATA_DIRS=$PREFIX/share:\${XDG_DATA_DIRS:-/usr/local/share:/usr/share}
ENV
echo "Qt $("$PREFIX/bin/qmake6" -query QT_VERSION 2>/dev/null) + Kirigami/Breeze $KIRIGAMI_TAG ready. Run: source $PREFIX/env.sh"
