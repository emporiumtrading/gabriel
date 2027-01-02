FROM nousresearch/hermes-agent@sha256:9c5561579f3ffdf333401797094ac3a743738d6c25d40f4331c7bf77b694238d AS upstream
USER 0:0
COPY gabriel/hermes/prepare_runtime.py /prepare-runtime.py
COPY gabriel/hermes/requirements.lock /expected-requirements.lock
RUN /opt/hermes/.venv/bin/python /prepare-runtime.py

FROM python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS sqlite-build
ARG SQLITE_AUTOCONF_VERSION=3540100
ARG SQLITE_SHA3_256=b6ced585c750916b1052667239a12c25a7ff34e7f06e1e6e01ecb0427657d9c4
# Alpine 3.54.1-r2 backports these FTS5 fixes onto the October 3.54.1 amalgamation.
COPY gabriel/hermes/sqlite-patches/CVE-2026-154740.patch /tmp/CVE-2026-154740.patch
COPY gabriel/hermes/sqlite-patches/CVE-2026-154739.patch /tmp/CVE-2026-154739.patch
RUN apk add --no-cache \
        libgcc=15.2.0-r5 jansson=2.15.0-r0 libstdc++=15.2.0-r5 zstd-libs=1.6.0-r1 \
        binutils=2.45.1-r1 libmagic=5.47-r2 file=5.47-r2 libgcc-static=15.2.0-r5 \
        libgomp=15.2.0-r5 libatomic=15.2.0-r5 gmp=6.3.0-r4 isl26=0.26-r2 \
        mpfr4=4.2.2-r0 mpc1=1.3.1-r1 gcc=15.2.0-r5 libstdc++-dev=15.2.0-r5 \
        musl-dev=1.2.6-r5 g++=15.2.0-r5 make=4.4.1-r4 fortify-headers=3.0.1-r2 \
        patch=2.8.1-r0 build-base=0.5-r4 brotli-libs=1.2.1-r0 c-ares=1.34.9-r0 \
        libunistring=1.4.2-r0 libidn2=2.3.8-r0 nghttp2-libs=1.70.0-r0 libpsl=0.21.5-r3 \
        libcurl=8.23.0-r0 curl=8.23.0-r0 \
    && curl --fail --location --proto '=https' --tlsv1.2 \
        "https://sqlite.org/2026/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}.tar.gz" -o /tmp/sqlite.tar.gz \
    && python -c "import hashlib,pathlib; p=pathlib.Path('/tmp/sqlite.tar.gz'); assert hashlib.sha3_256(p.read_bytes()).hexdigest()=='${SQLITE_SHA3_256}'" \
    && python -c "import hashlib,pathlib; assert hashlib.sha3_256(pathlib.Path('/tmp/CVE-2026-154740.patch').read_bytes()).hexdigest()=='a5e70713f3a37a75d7e89a42d1b31e870b9141f7f6dcdf54c30d57b4193283fd'" \
    && python -c "import hashlib,pathlib; assert hashlib.sha3_256(pathlib.Path('/tmp/CVE-2026-154739.patch').read_bytes()).hexdigest()=='f24ed81388b1caa6497e96dbaf0af35956bf684e8dc84166338dd8ba505d039b'" \
    && tar -xzf /tmp/sqlite.tar.gz -C /tmp \
    && cd "/tmp/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}" \
    && patch -p1 < /tmp/CVE-2026-154740.patch \
    && patch -p1 < /tmp/CVE-2026-154739.patch \
    && grep -F "iVal<2 || i>n" sqlite3.c \
    && grep -F "0xFFFF - FTS5_DATA_PADDING" sqlite3.c \
    && CFLAGS='-O2 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_SESSION -DSQLITE_SECURE_DELETE' \
        ./configure --prefix=/opt/sqlite-fixed --disable-static \
    && make -j"$(nproc)" \
    && make install

FROM python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 HOME=/tmp HERMES_HOME=/tmp HERMES_DISABLE_LAZY_INSTALLS=1
# sqlite-libs is upgraded to the reviewed 3.54.1-r2 revision, then its packaged
# library is replaced with the verified 3.54.1 build that includes the same FTS5
# backports. Alpine publishes BusyBox revisions to x86_64 and aarch64 at different times.
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 sqlite_pin=3.54.1-r2 ;; \
        arm64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 sqlite_pin=3.54.1-r2 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apk add --no-cache \
        apk-tools="$apk_pin" libapk="$apk_pin" \
        busybox="$busybox_pin" busybox-binsh="$busybox_pin" ssl_client="$busybox_pin" \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 libffi=3.8.3-r0 \
        xz-libs=5.8.5-r0 zlib=1.4-r0 sqlite-libs="$sqlite_pin" \
    && apk list -I sqlite-libs | grep -F "sqlite-libs-$sqlite_pin" \
    && rm -f /usr/lib/libsqlite3.so /usr/lib/libsqlite3.so.0 /usr/lib/libsqlite3.so.3.53.4 /usr/lib/libsqlite3.so.3.54.1
COPY --from=sqlite-build /opt/sqlite-fixed/lib/libsqlite3.so* /usr/lib/
COPY --from=upstream /payload/hermes /opt/hermes
COPY --from=upstream /payload/requirements.lock /opt/gabriel-hermes/requirements.lock
COPY --from=upstream /payload/image-provenance.json /etc/hermes/image-provenance.json
RUN python -m venv /opt/hermes/.venv \
    && /opt/hermes/.venv/bin/pip install --no-cache-dir --no-deps --no-compile -r /opt/gabriel-hermes/requirements.lock \
    && /opt/hermes/.venv/bin/pip check \
    && /opt/hermes/.venv/bin/python -c "import sqlite3; assert sqlite3.sqlite_version == '3.54.1'" \
    && /opt/hermes/.venv/bin/python -c "import sqlite3; db=sqlite3.connect(':memory:'); db.execute(\"CREATE VIRTUAL TABLE ft USING fts5(body)\"); db.execute(\"INSERT INTO ft(ft, rank) VALUES('pgsz', 65536)\"); db.execute(\"INSERT INTO ft(rowid, body) VALUES(1, replace(hex(zeroblob(200000)), '00', 'a '))\"); assert db.execute(\"SELECT rowid FROM ft('a')\").fetchall()==[(1,)]; db.execute(\"INSERT INTO ft(ft) VALUES('integrity-check')\")" \
    && test ! -e /usr/lib/libsqlite3.so.3.53.4 \
    && apk list -I sqlite-libs | grep -F "sqlite-libs-3.54.1-r2" \
    && ! command -v sqlite3
COPY gabriel/hermes/runtime.py gabriel/hermes/server.py gabriel/hermes/prepare_runtime.py gabriel/hermes/Dockerfile /opt/gabriel-hermes/
COPY gabriel/toolbus.py /opt/gabriel-hermes/toolbus.py
# Only exec-form Python entrypoints run in the final image. Preserve trust roots
# and account data, then recreate mount points owned by alpine-baselayout.
RUN apk add --no-network ca-certificates-bundle alpine-baselayout-data && \
    apk del --no-network ca-certificates alpine-baselayout busybox busybox-binsh ssl_client
RUN ["python", "-c", "import os; os.makedirs('/run', exist_ok=True); os.makedirs('/tmp', exist_ok=True); os.chmod('/tmp', 0o1777)"]
USER 10001:10001
RUN ["/opt/hermes/.venv/bin/python", "-c", "import os, ssl, tempfile, sqlite3, shutil; assert not any(shutil.which(c) for c in ('busybox','sh','ssl_client')); assert os.getuid() == 10001; assert ssl.create_default_context().get_ca_certs(); assert sqlite3.sqlite_version == '3.54.1'; assert not any(os.path.lexists(p) for p in ('/bin/sh','/bin/busybox','/usr/bin/ssl_client')); tempfile.TemporaryFile().close()"]
WORKDIR /opt/gabriel-hermes
ENTRYPOINT ["/opt/hermes/.venv/bin/python", "/opt/gabriel-hermes/server.py"]

