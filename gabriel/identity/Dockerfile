ARG IDENTITY_BASE=python:3.11.18-alpine3.24@sha256:8b92101d156b060d6999d3382bbe98f6851fbbf7c4bddbe3833818f3565d2b4c
FROM ${IDENTITY_BASE} AS extension-package
WORKDIR /build
COPY gabriel/browser_extension/ ./extension/
COPY tooling/scripts/gabriel_extension_package.py ./
RUN python gabriel_extension_package.py extension gabriel-browser.zip > gabriel-browser.json

FROM ${IDENTITY_BASE} AS runtime
LABEL org.gabriel.installation-db-tls="v1"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# Exact signed package versions make the layer reproducible; a newer repository
# publication fails closed until this reviewed pin is advanced. Alpine publishes
# apk-tools, BusyBox, Kerberos and SQLite revisions to x86_64 and aarch64 at different times, so the
# exact reviewed revision is architecture-specific. Retry only the transient
# apk self-upgrade index failure, then fail the layer.
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 sqlite_pin=3.54.1-r2 krb5_pin=1.22.5-r0 ;; \
        arm64) apk_pin=3.0.15-r0 busybox_pin=1.37.0-r35 sqlite_pin=3.54.1-r2 krb5_pin=1.22.5-r0 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    delay=3; \
    until apk add --no-cache \
        apk-tools="$apk_pin" libapk="$apk_pin" \
        busybox="$busybox_pin" busybox-binsh="$busybox_pin" ssl_client="$busybox_pin" \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 libffi=3.8.3-r0 \
        xz-libs=5.8.5-r0 krb5-libs="$krb5_pin" sqlite-libs="$sqlite_pin" \
        zlib=1.4-r0; do \
        if [ "$delay" -gt 9 ]; then \
            apk policy --no-cache krb5-libs busybox apk-tools libapk sqlite-libs || true; \
            exit 1; \
        fi; \
        sleep "$delay"; \
        delay=$((delay * 3)); \
    done; \
    apk info -e zlib; \
    apk info -e krb5-libs; \
    lib=$(readlink -f /usr/lib/libsqlite3.so.0); \
    test -s "$lib"; \
    apk info --who-owns "$lib" | grep -F "sqlite-libs-$sqlite_pin"
COPY gabriel/identity/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY --from=extension-package /build/gabriel-browser.zip /build/gabriel-browser.json /app/gabriel/identity/
COPY gabriel/__init__.py gabriel/capabilities.py gabriel/toolbus.py /app/gabriel/
COPY gabriel/knowledge/ /app/gabriel/knowledge/
COPY gabriel/identity/__init__.py gabriel/identity/service.py gabriel/identity/machine.py gabriel/identity/tasks.py gabriel/identity/cli.py gabriel/identity/vault.py gabriel/identity/vault_cli.py gabriel/identity/retention.py gabriel/identity/hunt_playbook_reviews.py gabriel/identity/actions.py gabriel/identity/cases.py gabriel/identity/evidence_store.py gabriel/identity/case_cli.py gabriel/identity/schema.sql gabriel/identity/schema_v2.sql gabriel/identity/schema_v3.sql gabriel/identity/schema_v4.sql gabriel/identity/schema_v5.sql gabriel/identity/schema_v6.sql gabriel/identity/schema_v7.sql gabriel/identity/schema_v8.sql /app/gabriel/identity/
RUN mkdir -p /var/lib/gabriel-evidence /intake && chown 10001:10001 /var/lib/gabriel-evidence
COPY gabriel/identity/checkpoints.py gabriel/identity/checkpoint_service.py gabriel/identity/checkpoint_policy.py gabriel/identity/schema_v9.sql /app/gabriel/identity/
COPY gabriel/identity/evidence_crypto.py gabriel/identity/evidence_keys.py gabriel/identity/key_retirement.py gabriel/identity/schema_v10.sql /app/gabriel/identity/
COPY gabriel/identity/browser_sessions.py gabriel/identity/browser_cli.py gabriel/identity/schema_v11.sql /app/gabriel/identity/
COPY gabriel/identity/browser_observations.py gabriel/identity/schema_v12.sql /app/gabriel/identity/
COPY gabriel/identity/knowledge_base.py gabriel/identity/stix_reader.py gabriel/identity/attack_mapper.py gabriel/identity/d3fend_mapper.py gabriel/identity/file_identify.py gabriel/identity/content_screen.py gabriel/identity/injection_detect.py gabriel/identity/injection_suite.py gabriel/identity/qualification_harness.py gabriel/identity/ocsf_normalize.py gabriel/identity/situation_picture.py gabriel/identity/export_adapters.py gabriel/identity/forensic_tools.py gabriel/identity/simulated_trial.py gabriel/identity/knowledge_candidates.py gabriel/identity/upgrade_views.py /app/gabriel/identity/
COPY gabriel/identity/browser_navigation.py gabriel/identity/schema_v21.sql /app/gabriel/identity/
COPY gabriel/identity/schema_v22.sql /app/gabriel/identity/
COPY --chmod=0644 gabriel/identity/browser_gateway.py gabriel/identity/browser_review.py gabriel/identity/gateway_cli.py /app/gabriel/identity/
COPY gabriel/identity/reports.py gabriel/identity/environment.py /app/gabriel/identity/
COPY gabriel/identity/browser_text_review.py gabriel/identity/browser_memory.py /app/gabriel/identity/
COPY gabriel/identity/specialist_qualification.py /app/gabriel/identity/
COPY gabriel/identity/component_report.py gabriel/identity/release_dashboard.py gabriel/identity/review_provenance.py gabriel/identity/dependency_review.py gabriel/identity/requirements.txt /app/gabriel/identity/
COPY gabriel/identity/personal_providers.py gabriel/identity/specialist_agents.py gabriel/identity/schema_v29.sql /app/gabriel/identity/
COPY gabriel/identity/schema_v27.sql gabriel/identity/schema_v28.sql gabriel/identity/browser_ai.py /app/gabriel/identity/
COPY gabriel/hermes/runtime.py gabriel/hermes/server.py gabriel/hermes/prepare_runtime.py gabriel/hermes/Dockerfile gabriel/hermes/requirements.lock /app/gabriel/hermes/
COPY gabriel/identity/hermes_qualification.py gabriel/identity/hermes_bridge.py gabriel/identity/hermes_supervisor.py gabriel/identity/browser_hermes.py gabriel/identity/mcp_gateway.py gabriel/identity/schema_v30.sql gabriel/identity/schema_v31.sql gabriel/identity/schema_v32.sql gabriel/identity/schema_v33.sql gabriel/identity/schema_v34.sql gabriel/identity/schema_v35.sql /app/gabriel/identity/
COPY gabriel/identity/installation.py gabriel/identity/backup_archive.py gabriel/identity/oidc_validation.py /app/gabriel/identity/
RUN mkdir -p /var/lib/gabriel-workbench && chown 10001:10001 /var/lib/gabriel-workbench && chmod 700 /var/lib/gabriel-workbench
COPY --chmod=u=rwX,go=rX gabriel/identity/guardian_ui/ /app/gabriel/identity/guardian_ui/
COPY --chmod=0644 gabriel/identity/workbench.py gabriel/identity/workbench_browser.py gabriel/identity/workbench_cli.py gabriel/identity/response_proposals.py gabriel/identity/detection_proposals.py gabriel/identity/oidc_flow.py gabriel/identity/search_drafts.py gabriel/identity/model_answer_reviews.py gabriel/identity/model_evaluation_followups.py /app/gabriel/identity/
COPY --chmod=0644 gabriel/identity/analyst_views.py gabriel/identity/operations.py gabriel/identity/console_compatibility.py gabriel/identity/ai_egress_proxy.py /app/gabriel/identity/
COPY gabriel/identity/case_workflow.py gabriel/identity/schema_v13.sql gabriel/identity/schema_v36.sql gabriel/identity/schema_v37.sql gabriel/identity/schema_v38.sql gabriel/identity/schema_v39.sql gabriel/identity/schema_v40.sql gabriel/identity/schema_v41.sql gabriel/identity/schema_v42.sql gabriel/identity/schema_v43.sql gabriel/identity/schema_v44.sql gabriel/identity/schema_v45.sql gabriel/identity/schema_v46.sql gabriel/identity/schema_v47.sql gabriel/identity/schema_v48.sql gabriel/identity/schema_v49.sql gabriel/identity/schema_v50.sql gabriel/identity/schema_v51.sql gabriel/identity/schema_v52.sql gabriel/identity/schema_v53.sql gabriel/identity/schema_v54.sql gabriel/identity/schema_v55.sql gabriel/identity/schema_v56.sql gabriel/identity/schema_v57.sql gabriel/identity/schema_v58.sql gabriel/identity/schema_v59.sql gabriel/identity/schema_v60.sql /app/gabriel/identity/
COPY gabriel/identity/case_graph.py gabriel/identity/schema_v61.sql gabriel/identity/schema_v62.sql gabriel/identity/schema_v63.sql gabriel/identity/schema_v64.sql gabriel/identity/schema_v65.sql gabriel/identity/schema_v66.sql gabriel/identity/schema_v67.sql gabriel/identity/schema_v68.sql gabriel/identity/schema_v69.sql gabriel/identity/schema_v70.sql gabriel/identity/report_grants.py gabriel/identity/trigger_engine.py gabriel/identity/trigger_service.py /app/gabriel/identity/
COPY gabriel/identity/specialists.py gabriel/identity/specialist_contracts.py gabriel/identity/schema_v14.sql /app/gabriel/identity/
COPY gabriel/identity/memory.py gabriel/identity/schema_v15.sql /app/gabriel/identity/
COPY gabriel/identity/model_evaluation.py gabriel/identity/model_protocol.py gabriel/identity/model_routes.py gabriel/identity/model_transport.py gabriel/identity/model_worker.py /app/gabriel/identity/
COPY gabriel/identity/model_input.py /app/gabriel/identity/
COPY gabriel/identity/attack_patterns.py gabriel/identity/hunt_playbooks.py /app/gabriel/identity/
COPY gabriel/identity/wazuh_events.py gabriel/identity/source_events.py gabriel/identity/console_orientation.py gabriel/identity/orientation_schema.py /app/gabriel/identity/
COPY gabriel/identity/attack_pattern_runs.py gabriel/identity/schema_v23.sql /app/gabriel/identity/
COPY --chmod=0644 gabriel/identity/device_inquiries.py gabriel/identity/browser_comparisons.py gabriel/identity/browser_timing.py gabriel/identity/browser_delivery.py gabriel/identity/browser_traces.py gabriel/identity/browser_sequences.py gabriel/identity/browser_peers.py gabriel/identity/investigation_report.py gabriel/identity/device_handoffs.py gabriel/identity/team_instruction.py gabriel/identity/operation_review.py gabriel/identity/referral_memory.py /app/gabriel/identity/
COPY --chmod=0644 gabriel/identity/surface_memory.py gabriel/identity/hunt_pivots.py gabriel/identity/hunt_challenges.py gabriel/identity/page_context.py gabriel/identity/hermes_dispatch.py gabriel/identity/field_review.py gabriel/identity/token_review.py gabriel/identity/device_review.py gabriel/identity/role_lessons.py gabriel/identity/evidence_ranking.py gabriel/identity/evidence_centroids.json gabriel/identity/specialist_team.py gabriel/identity/adaptive_skills.py gabriel/identity/hunt_questions.py gabriel/identity/route_learning.py gabriel/identity/routing_model.py gabriel/identity/candidate87.json gabriel/identity/hunt_reasoning.py gabriel/identity/browser_table_facts.py gabriel/identity/specialist_followups.py gabriel/identity/local_investigation.py gabriel/identity/hunt_followup.py gabriel/identity/hunt_session.py gabriel/identity/hunt_comparison.py gabriel/identity/hunt_render.py gabriel/identity/hunt_review.py gabriel/identity/hunt_brief.py /app/gabriel/identity/
RUN mkdir -p /app/gabriel/security
COPY --chmod=0644 gabriel/security/approved-models.json /app/gabriel/security/
COPY gabriel/identity/browser_events.py gabriel/identity/browser_specialists.py gabriel/identity/schema_v24.sql gabriel/identity/schema_v26.sql /app/gabriel/identity/
COPY gabriel/identity/specialist_analysis_runs.py gabriel/identity/schema_v20.sql /app/gabriel/identity/
COPY gabriel/identity/provider_onboarding.py gabriel/identity/schema_v19.sql gabriel/identity/specialist_analysis.py /app/gabriel/identity/
COPY gabriel/identity/model_answers.py gabriel/identity/schema_v18.sql /app/gabriel/identity/
COPY gabriel/identity/coordinator.py gabriel/identity/specialist_collaboration.py gabriel/identity/schema_v17.sql gabriel/identity/schema_v25.sql /app/gabriel/identity/
COPY gabriel/identity/model_budget.py gabriel/identity/budget_cli.py gabriel/identity/schema_v16.sql /app/gabriel/identity/
RUN python -c "import ast,pathlib; [ast.parse(p.read_text(),filename=str(p)) for p in pathlib.Path('/app/gabriel').rglob('*.py')]"
COPY gabriel/toolbox/ /app/gabriel/toolbox/
COPY gabriel/identity/investigation_tools.py gabriel/identity/grounded_skills.py gabriel/identity/reviewed_memory.py gabriel/identity/skill_catalog.py gabriel/identity/catalog_skills.py gabriel/identity/catalog_dfir.py gabriel/identity/catalog_dfir_artifacts.py gabriel/identity/dfir_bounded_parsers.py gabriel/identity/catalog_detection.py gabriel/identity/catalog_detection_sources.py gabriel/identity/catalog_identity.py gabriel/identity/catalog_identity_extended.py gabriel/identity/catalog_scope.py gabriel/identity/catalog_scope_extended.py gabriel/identity/catalog_hardening.py gabriel/identity/catalog_telemetry.py gabriel/identity/catalog_telemetry_triage.py gabriel/identity/catalog_telemetry_triage_manifest.json gabriel/identity/catalog_intelligence.py gabriel/identity/catalog_intel_hunt.py gabriel/identity/catalog_exposure.py gabriel/identity/catalog_exposure_cloud_extended.py gabriel/identity/catalog_cloud.py gabriel/identity/catalog_timeline.py gabriel/identity/catalog_hunting.py gabriel/identity/catalog_recovery.py gabriel/identity/catalog_response_recovery.py gabriel/identity/skill_roadmap.json gabriel/identity/catalog_exposure_cloud_manifest.json gabriel/identity/catalog_response_recovery.integration.json /app/gabriel/identity/
COPY tooling/scripts/gabriel_report_archive.py /app/gabriel/identity/report_archive.py
COPY gabriel/identity/catalog_fragments/ /app/gabriel/identity/catalog_fragments/
COPY gabriel/identity/catalog_integration/ /app/gabriel/identity/catalog_integration/
COPY gabriel/identity/investigation_skills/ /app/gabriel/identity/investigation_skills/
# A private checkout may supply owner-only source files. Normalize just the
# packaged application, never the mounted evidence or credential directories.
RUN chmod -R a+rX /app/gabriel
USER 10001:10001
RUN python -c "from gabriel.identity import browser_review, device_handoffs, investigation_report, workbench"
ENTRYPOINT ["python", "-m", "gabriel.identity.cli"]

FROM runtime AS test
USER 0:0
RUN apk add --no-cache openssl=3.5.10-r0
COPY gabriel/identity/requirements-test.txt /tmp/requirements-test.txt
RUN pip install --no-cache-dir -r /tmp/requirements-test.txt
ENV PYTHONPATH=/app:/repo:/repo/tooling/scripts
WORKDIR /repo
COPY conftest.py pytest.ini /repo/
COPY tooling/scripts/gabriel_device_review.py /repo/tooling/scripts/
COPY tooling/scripts/pytest_isolated.py tooling/scripts/gabriel_identity_prepare.py tooling/scripts/gabriel_provider_keys.py tooling/scripts/gabriel_evidence_keys.py tooling/scripts/gabriel_install.py tooling/scripts/gabriel_backup_keys.py tooling/scripts/gabriel_toolbus_prepare.py /repo/tooling/scripts/
# The identity tests use generated browser fixtures and offline reviewer helpers.
# Keep these out of the runtime and signer stages.
COPY testing/gabriel_browser/ /repo/testing/gabriel_browser/
# blind_series.build fingerprints these paths relative to the test checkout.
COPY tooling/scripts/gabriel_local_reviewer.swift /repo/tooling/scripts/
COPY gabriel/identity/team_instruction.py gabriel/identity/role_lessons.py /repo/gabriel/identity/
COPY tooling/scripts/gabriel_hunt_pilot.py tooling/scripts/gabriel_hunt_archive.py tooling/scripts/gabriel_local_supervisor.py tooling/scripts/gabriel_surface.py /repo/tooling/scripts/
COPY tooling/scripts/gabriel_closing_review.py tooling/scripts/gabriel_comparison.py tooling/scripts/gabriel_handoff.py tooling/scripts/gabriel_native_team.py tooling/scripts/gabriel_workbench_team.py /repo/tooling/scripts/
COPY gabriel/hermes/local_supervisor.py /app/gabriel/hermes/
COPY gabriel/identity/ownership.py gabriel/identity/ownership_context.py gabriel/identity/permission_review.py /app/gabriel/identity/
COPY gabriel/identity/supervisor_review.py gabriel/identity/legitimate_activity.py gabriel/identity/evidence_checks.py /app/gabriel/identity/
COPY testing/gabriel_identity/ /repo/testing/gabriel_identity/
COPY testing/gabriel_model_lab/ /repo/testing/gabriel_model_lab/
COPY gabriel/browser_extension/ /repo/gabriel/browser_extension/
COPY gabriel/toolbus.py /repo/gabriel/toolbus.py
COPY gabriel/toolbox/server.py /repo/gabriel/toolbox/server.py
COPY gabriel/hermes/ /repo/gabriel/hermes/
COPY tooling/scripts/gabriel_extension_package.py tooling/scripts/gabriel_candidate_export.py tooling/scripts/gabriel_report_archive.py /repo/tooling/scripts/
COPY gabriel/identity/checkpoint_cli.py /app/gabriel/identity/
COPY gabriel/identity/provider_probe.py gabriel/identity/model_lab.py /app/gabriel/identity/
COPY gabriel/identity/model_validation.py /app/gabriel/identity/
RUN chmod -R a+rX /repo /app/gabriel
RUN python -c "import ast,pathlib; [ast.parse(p.read_text(),filename=str(p)) for p in pathlib.Path('/repo/testing/gabriel_identity').rglob('*.py')]"
# Each HTTPS test launches a fresh CLI. Compile only the test image's
# application modules after the final COPY. Keep source validation enabled.
RUN python -m compileall -q -f --invalidation-mode checked-hash /app/gabriel/identity
USER 10001:10001
RUN python -c "from importlib.util import cache_from_source, source_hash; from pathlib import Path; \
    files = [Path('/app/gabriel/identity') / name for name in ('workbench.py', 'workbench_cli.py')]; \
    assert all(Path(cache_from_source(str(p))).read_bytes()[4:16] == (3).to_bytes(4, 'little') + source_hash(p.read_bytes()) for p in files), 'expected checked-hash Workbench bytecode'"
# Fail during the build under the suite UID, before starting database fixtures.
RUN python -c "import gabriel_device_review; from gabriel.identity import ownership_context; from testing.gabriel_browser import operation_chain, case_recall_probe; from tooling.scripts import gabriel_hunt_pilot, gabriel_hunt_archive, gabriel_closing_review, gabriel_comparison, gabriel_handoff, gabriel_workbench_team"
RUN python -c "from pathlib import Path; assert all((Path('/repo/gabriel/identity') / name).read_bytes() == (Path('/app/gabriel/identity') / name).read_bytes() for name in ('team_instruction.py', 'role_lessons.py'))" \
    && python -m pytest -q -p no:cacheprovider testing/gabriel_identity/test_classroom_transfer.py::test_changed_build_cannot_reuse_results
ENTRYPOINT ["python", "tooling/scripts/pytest_isolated.py", "all", "testing/gabriel_identity", "--strict", "--parallel", "1"]

FROM ${IDENTITY_BASE} AS checkpoint-signer
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY gabriel/identity/requirements-signer.txt /tmp/requirements-signer.txt
RUN pip install --no-cache-dir -r /tmp/requirements-signer.txt
COPY gabriel/__init__.py /app/gabriel/
COPY gabriel/identity/__init__.py gabriel/identity/checkpoints.py gabriel/identity/checkpoint_cli.py /app/gabriel/identity/
USER 10001:10001
ENTRYPOINT ["python", "-m", "gabriel.identity.checkpoint_cli"]

# Browser binaries require glibc; this test harness installs its own Debian dependencies.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS browser-lab
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY gabriel/identity/requirements.txt gabriel/identity/requirements-browser.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY --from=runtime /app/gabriel /app/gabriel
USER 0:0
ARG LAB_UID=10001
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip libnss3-tools xvfb xauth xdotool openbox scrot fonts-liberation \
    && curl --fail --location --proto '=https' --tlsv1.2 https://github.com/brave/brave-browser/releases/download/v1.97.59/brave-browser_1.97.59_amd64.deb -o /tmp/brave.deb \
    && echo '666f817b640a3284fbb5c9b34917b78854e2acd92fa7febad704dc2b29349be5  /tmp/brave.deb' | sha256sum -c - \
    && curl --fail --location --proto '=https' --tlsv1.2 https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg -o /usr/share/keyrings/brave-browser-archive-keyring.gpg \
    && curl --fail --location --proto '=https' --tlsv1.2 https://brave-browser-apt-release.s3.brave.com/brave-browser.sources -o /etc/apt/sources.list.d/brave-browser-release.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends /tmp/brave.deb \
    && curl --fail --location --proto '=https' --tlsv1.2 https://storage.googleapis.com/chrome-for-testing-public/155.0.8059.84/linux64/chrome-linux64.zip -o /tmp/chrome.zip \
    && echo 'cf0f049892dea22e6a6db26d47ed0d7776b7158edcbec4634086633df8bafcbc  /tmp/chrome.zip' | sha256sum -c - \
    && unzip -q /tmp/chrome.zip -d /opt \
    && pip install --no-cache-dir -r /tmp/requirements-browser.txt \
    && useradd --uid "$LAB_UID" --create-home browserlab
COPY gabriel/browser_extension/ /repo/gabriel/browser_extension/
COPY testing/gabriel_browser/ /repo/testing/gabriel_browser/
COPY testing/gabriel_identity/tls_lab.py testing/gabriel_identity/hunt_fixture.py /repo/testing/gabriel_identity/
COPY tooling/scripts/gabriel_extension_package.py /repo/tooling/scripts/
ENV PYTHONPATH=/app:/repo
WORKDIR /repo
USER browserlab
ENTRYPOINT ["timeout", "--kill-after=10", "420", "bash", "testing/gabriel_browser/start.sh"]

FROM runtime AS production
USER 0:0
# Production installs dependencies at build time; bundled build tools add attack surface.
# Production uses PostgreSQL and local or federated identity. Omit optional
# CPython SQLite and NIS extensions and their system dependencies. Preserve
# every other upstream Python SONAME. Let APK resolve reverse dependencies
# and fail if the unused packages are still required.
RUN set -eux; \
    apk info -R .python-rundeps | sed '1d' | grep -Fvx -e 'so:libsqlite3.so.0' -e 'so:libnsl.so.3' -e 'so:libtirpc.so.3' > /tmp/gabriel-python-sonames; \
    test -s /tmp/gabriel-python-sonames; \
    apk add --no-cache --virtual .gabriel-python-rundeps $(cat /tmp/gabriel-python-sonames); \
    rm -f /usr/local/lib/python3.11/lib-dynload/_sqlite3*.so /usr/local/lib/python3.11/lib-dynload/nis.*.so; \
    apk del .python-rundeps sqlite-libs krb5-libs; \
    for pkg in sqlite-libs libnsl libtirpc krb5-libs; do if apk info -e "$pkg"; then exit 1; fi; done; \
    python -c "import gabriel.identity.cli, gabriel.identity.service, psycopg, argon2, cryptography, gunicorn, yara, dpkt"; \
    rm /tmp/gabriel-python-sonames
RUN python -m pip uninstall --yes setuptools wheel pip \
    && python -c "from importlib.util import find_spec; assert all(find_spec(name) is None for name in ('setuptools','wheel','pip','nis','_sqlite3')); import psycopg, argon2, cryptography, gunicorn, yara, dpkt"
# Backport CPython PR 163473 (d32fe73bd161a7512e7f1450948b2f0142d5398c).
# Bind both ends to upstream bytes so a base change requires fresh review.
RUN python - <<'PYTHON'
import hashlib
import pathlib
import sysconfig

client = pathlib.Path(sysconfig.get_path("stdlib")) / "http/client.py"
source = client.read_bytes()
if hashlib.sha256(source).hexdigest() != "1d41c7caf2d3b263a6e1e313120db4c8fc5021c0c9783ee861bf1a43c9cde5d8":
    raise SystemExit("Review the HTTP backport against this Python base")
lines = source.decode().splitlines(keepends=True)
lines[376:387] = r'''        lengths_csv = ",".join(self.headers.get_all("content-length", ()))
        # RFC 9112, section 5.1: optional whitespace (SP / HTAB) around
        # the field value is not part of the value.
        lengths = [v.strip(' \t') for v in lengths_csv.split(",")]
        length = lengths.pop() if lengths else ""
        if self.chunked:
            # NOTE: RFC 2616, S4.4, #3 says we ignore this if tr_enc is "chunked"
            self.length = None
        elif not all(v == length for v in lengths):
            # RFC 9112, section 6.3: An invalid Content-Length is an
            # unrecoverable error unless it's a comma-separated list of all
            # the same value.
            raise HTTPException(f"got conflicting Content-Length values")
        elif _is_legal_content_length(length):
            self.length = int(length)
'''
lines[166:166] = r'''
# RFC 9112: Content-Length = 1*DIGIT and chunk-size = 1*HEXDIG.
# int() is more permissive, so we match against the grammar before calling it.
_is_legal_content_length = re.compile(r'[0-9]+').fullmatch
'''
patched = "".join(lines).encode()
if hashlib.sha256(patched).hexdigest() != "e75b0e91bdac1085aef409b33761d6ec3e2de8b013593b45765464ef3447daff":
    raise SystemExit("Unexpected CPython backport")
client.write_bytes(patched)
for cache in (client.parent / "__pycache__").glob("client.*.pyc"):
    cache.unlink()
PYTHON

RUN python - <<'PYTHON'
import http.client
import io
class Reply:
    def makefile(self, *args):
        return io.BytesIO(b"HTTP/1.1 200 OK\r\n"+headers+b"\r\n\r\nok")
for values, reject in [(("2",),False),(("2","2"),False),(("2, 2",),False),(("2","3"),True),(("2, 3",),True)]:
    headers=b"\r\n".join(b"Content-Length: "+v.encode() for v in values)
    response=http.client.HTTPResponse(Reply())
    try:
        response.begin()
    except http.client.HTTPException as error:
        assert reject and "conflicting" in str(error), values
    else:
        assert not reject and response.length==2 and response.read()==b"ok", values
print("5 response parsing checks passed")
PYTHON

# Production uses exec-form Python entrypoints. Keep the trust bundle and
# account data without the shell-dependent certificate updater or init scripts.
RUN apk add --no-network ca-certificates-bundle alpine-baselayout-data && \
    apk del --no-network ca-certificates alpine-baselayout busybox busybox-binsh ssl_client
# alpine-baselayout owns empty mount points, including the writable temp dir.
RUN ["python", "-c", "import os; os.makedirs('/run', exist_ok=True); os.makedirs('/tmp', exist_ok=True); os.chmod('/tmp', 0o1777)"]
USER 10001:10001
RUN ["python", "-c", "import os, ssl, tempfile, gabriel.identity.cli; assert os.getuid() == 10001; assert ssl.create_default_context().get_ca_certs(); assert not any(os.path.lexists(p) for p in ('/bin/sh','/bin/busybox','/usr/bin/ssl_client')); tempfile.TemporaryFile().close()"]
