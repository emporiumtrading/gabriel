FROM nousresearch/hermes-agent@sha256:9c5561579f3ffdf333401797094ac3a743738d6c25d40f4331c7bf77b694238d AS upstream
USER 0:0
COPY gabriel/hermes/prepare_runtime.py /prepare-runtime.py
COPY gabriel/hermes/requirements.lock /expected-requirements.lock
RUN /opt/hermes/.venv/bin/python /prepare-runtime.py

FROM python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS sqlite-build
# Temporary upstream development snapshot: contains both December 16 FTS5
# security corrections. Do not relabel as a released SQLite version.
# Keep the verified autoconf build wrapper and compile flags from the prior
# native qualification, but replace its C/header with the pinned amalgamation.
ARG SQLITE_AUTOCONF_VERSION=3540100
ARG SQLITE_SHA3_256=b6ced585c750916b1052667239a12c25a7ff34e7f06e1e6e01ecb0427657d9c4
RUN apk add --no-cache \
        libgcc=15.2.0-r5 jansson=2.15.0-r0 libstdc++=15.2.0-r5 zstd-libs=1.6.0-r1 \
        binutils=2.45.1-r1 libmagic=5.47-r2 file=5.47-r2 libgcc-static=15.2.0-r5 \
        libgomp=15.2.0-r5 libatomic=15.2.0-r5 gmp=6.3.0-r4 isl26=0.26-r2 \
        mpfr4=4.2.2-r0 mpc1=1.3.1-r1 gcc=15.2.0-r5 libstdc++-dev=15.2.0-r5 \
        musl=1.2.6-r5 musl-dev=1.2.6-r5 g++=15.2.0-r5 make=4.4.1-r4 fortify-headers=3.0.1-r2 \
        patch=2.8.1-r0 build-base=0.5-r4 brotli-libs=1.2.1-r0 c-ares=1.34.9-r0 \
        libunistring=1.4.2-r0 libidn2=2.3.8-r0 nghttp2-libs=1.70.0-r0 libpsl=0.21.5-r3 \
        libcurl=8.23.0-r0 curl=8.23.0-r0 \
        git=2.54.1-r0 tcl=8.6.17-r1 openssl=3.5.10-r0 \
        apk-tools=3.0.15-r0 libapk=3.0.15-r0 \
    && apk info --who-owns /usr/include/stdio.h | grep -F 'musl-dev-1.2.6-r5' \
    && git init -q /tmp/sqlite-src \
    && cd /tmp/sqlite-src \
    && git remote add origin https://github.com/sqlite/sqlite.git \
    && git -c gc.auto=0 fetch -q --no-auto-maintenance --depth=2 origin 2f98790dd224128726c92a5771334d50fbab5f3a \
    && git checkout -q --detach 2f98790dd224128726c92a5771334d50fbab5f3a \
    && test "$(git rev-parse HEAD)" = 2f98790dd224128726c92a5771334d50fbab5f3a \
    && test "$(git rev-parse HEAD^)" = 2e21a28e8d6f579abceae3e995797a866e83356e \
    && test "$(cat VERSION)" = 3.56.0 \
    && test "$(cat manifest.uuid)" = bbbd431a20ffcc90d52cffd1e35eff7eeaef507b686aba88b1374b610bfd6377 \
    && ./configure --enable-fts5 \
    && make -j2 sqlite3.c sqlite3.h \
    && printf '%s  %s\n' 3ded791167e2349bfc502bc21cc43097c5a3c9ea93592bda206d1b3d19a1693f sqlite3.c 9b25dddbd4ea919badec2317f7b8a3da80886ded795c72b2cd7bdbfc8b3bfd31 sqlite3.h | sha256sum -c \
    && curl --fail --location --proto '=https' --tlsv1.2 \
        "https://sqlite.org/2026/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}.tar.gz" -o /tmp/sqlite.tar.gz \
    && python -c "import hashlib,pathlib; p=pathlib.Path('/tmp/sqlite.tar.gz'); assert hashlib.sha3_256(p.read_bytes()).hexdigest()=='${SQLITE_SHA3_256}'" \
    && tar -xzf /tmp/sqlite.tar.gz -C /tmp \
    && cd "/tmp/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}" \
    && cp /tmp/sqlite-src/sqlite3.c /tmp/sqlite-src/sqlite3.h . \
    && CFLAGS='-O2 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_SESSION -DSQLITE_SECURE_DELETE' \
        ./configure --prefix=/opt/sqlite-fixed --disable-static \
    && make -j"$(nproc)" \
    && cmp sqlite3.c /tmp/sqlite-src/sqlite3.c \
    && cmp sqlite3.h /tmp/sqlite-src/sqlite3.h \
    && make install

# Package the actual runtime bytes, not just an updated version label.
# The temporary build key authenticates transport within this build only; it
# is removed in the same layer and is NOT an independent release signature.
RUN --network=none set -eu; \
    root=/tmp/sqlite-payload; \
    mkdir -p "$root/usr/lib" "$root/usr/share/gabriel-sqlite" /sqlite-package; \
    cp -a /opt/sqlite-fixed/lib/libsqlite3.so* "$root/usr/lib/"; \
    cd "$root"; \
    lib=$(readlink -f usr/lib/libsqlite3.so.0); \
    sha256sum "${lib#"$root"/}" > usr/share/gabriel-sqlite/library.sha256; \
    (cd /tmp/sqlite-src && sha256sum sqlite3.c sqlite3.h) > usr/share/gabriel-sqlite/amalgamation.sha256; \
    printf '%s\n' 2f98790dd224128726c92a5771334d50fbab5f3a > usr/share/gabriel-sqlite/source-commit.txt; \
    printf '%s\n' '2026-12-16 18:52:40 bbbd431a20ffcc90d52cffd1e35eff7eeaef507b686aba88b1374b610bfd6377' > usr/share/gabriel-sqlite/source-id.txt; \
    umask 077; \
    keydir=$(mktemp -d /tmp/sqlite-build-key.XXXXXX); key="$keydir/build.rsa"; \
    trap 'rm -f "$key"; rmdir "$keydir"' EXIT; \
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key" 2>/dev/null; \
    openssl pkey -in "$key" -pubout -out /sqlite-package/build.pub; \
    apk mkpkg --sign-key "$key" --files "$root" --output /sqlite-package/sqlite-libs.apk \
        --info name:sqlite-libs --info version:3.56.0_pre20261216-r0 --info origin:sqlite \
        --info "arch:$(apk --print-arch)" --info license:blessing --info url:https://sqlite.org/ \
        --info 'description:SQLite upstream development snapshot 2f98790 (Gabriel build)' \
        --info 'maintainer:Gabriel build' --info depends:musl --info provides:so:libsqlite3.so.0=0; \
    chmod 644 /sqlite-package/build.pub /sqlite-package/sqlite-libs.apk

FROM python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 HOME=/tmp HERMES_HOME=/tmp HERMES_DISABLE_LAZY_INSTALLS=1
# Alpine publishes BusyBox revisions to x86_64 and aarch64 at different times.
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 ;; \
        arm64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apk add --no-cache \
        apk-tools="$apk_pin" libapk="$apk_pin" \
        busybox="$busybox_pin" busybox-binsh="$busybox_pin" ssl_client="$busybox_pin" \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 libffi=3.8.3-r0 \
        xz-libs=5.8.5-r0 zlib=1.4-r0
# The release inventory permits literal, reviewed inter-stage COPY inputs.
# Only the signed public-source APK and its public verification key cross the
# stage boundary; the temporary private signing key was deleted in sqlite-build.
COPY --from=sqlite-build /sqlite-package/ /tmp/sqlite-package/
RUN --network=none set -eu; \
    mkdir /tmp/sqlite-no-keys /tmp/sqlite-keys; \
    if apk --keys-dir /tmp/sqlite-no-keys verify /tmp/sqlite-package/sqlite-libs.apk; then exit 1; fi; \
    cp /tmp/sqlite-package/build.pub /tmp/sqlite-keys/; \
    apk --keys-dir /tmp/sqlite-keys verify /tmp/sqlite-package/sqlite-libs.apk; \
    rm -f /usr/lib/libsqlite3.so*; \
    apk --no-network --keys-dir /tmp/sqlite-keys add /tmp/sqlite-package/sqlite-libs.apk; \
    rm -rf /tmp/sqlite-no-keys /tmp/sqlite-keys /tmp/sqlite-package; \
    cd /; sha256sum -c /usr/share/gabriel-sqlite/library.sha256; \
    lib=$(readlink -f /usr/lib/libsqlite3.so.0); \
    apk info --who-owns "$lib" | grep -F 'sqlite-libs-3.56.0_pre20261216-r0'
COPY --from=upstream /payload/hermes /opt/hermes
COPY --from=upstream /payload/requirements.lock /opt/gabriel-hermes/requirements.lock
COPY --from=upstream /payload/image-provenance.json /etc/hermes/image-provenance.json
RUN python -m venv /opt/hermes/.venv \
    && /opt/hermes/.venv/bin/pip install --no-cache-dir --no-deps --no-compile -r /opt/gabriel-hermes/requirements.lock \
    && /opt/hermes/.venv/bin/pip check \
    && /opt/hermes/.venv/bin/python -c "import sqlite3; assert sqlite3.sqlite_version == '3.56.0'; from pathlib import Path; assert sqlite3.connect(':memory:').execute('select sqlite_source_id()').fetchone()[0] == Path('/usr/share/gabriel-sqlite/source-id.txt').read_text().strip()" \
    && test ! -e /usr/lib/libsqlite3.so.3.53.4 \
    && ! command -v sqlite3
COPY gabriel/hermes/runtime.py gabriel/hermes/server.py gabriel/hermes/prepare_runtime.py gabriel/hermes/Dockerfile /opt/gabriel-hermes/
COPY gabriel/toolbus.py /opt/gabriel-hermes/toolbus.py
# Only exec-form Python entrypoints run in the final image. Preserve trust roots
# and account data, then recreate mount points owned by alpine-baselayout.
RUN apk add --no-network ca-certificates-bundle alpine-baselayout-data && \
    apk del --no-network ca-certificates alpine-baselayout busybox busybox-binsh ssl_client
RUN ["python", "-c", "import os; os.makedirs('/run', exist_ok=True); os.makedirs('/tmp', exist_ok=True); os.chmod('/tmp', 0o1777)"]
USER 10001:10001
RUN ["/opt/hermes/.venv/bin/python", "-c", "import os, ssl, tempfile, sqlite3; assert os.getuid() == 10001; assert ssl.create_default_context().get_ca_certs(); assert sqlite3.sqlite_version == '3.56.0'; assert not any(os.path.lexists(p) for p in ('/bin/sh','/bin/busybox','/usr/bin/ssl_client')); tempfile.TemporaryFile().close()"]
WORKDIR /opt/gabriel-hermes
ENTRYPOINT ["/opt/hermes/.venv/bin/python", "/opt/gabriel-hermes/server.py"]
