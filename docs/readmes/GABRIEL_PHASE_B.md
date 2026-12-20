# Browser and workbench engineering checks

Use generated data only. The tests never grant an adapter, approve source coverage or authorize a response.

| Item | Automated check | Boundary |
| --- | --- | --- |
| 9 | The packaged browser lab interrupts the real extension alarm for 47 seconds, checks the visible gap, restores alarms and verifies capture stops until approval. It also exercises dropped receipt responses. The activity smoke test hides the tab during an in-flight request, rejects a network read and checks that coming online cannot silently resume polling. | The alarm interruption simulates browser sleep. Physical sleep cycles and driver behavior need device validation. |
| 10 | The Windows job builds the ZIP, verifies bytes and metadata, unpacks it into a temporary directory and loads it into a fresh Chromium profile. It checks worker and popup communication, rejects sharing without pairing and verifies the next launch has no preview or approval. | Unpacked installation on Windows CI. Store delivery and managed browser policies remain separate. |
| 11 | The browser audit requires all 71 fixed workbench screen titles and the dynamic case detail page. It checks accessible control names, landmarks, IDs, overflow, keyboard focus and skip navigation at 390, 768 and 1280 pixels. It inspects the initial and expanded disclosures on generated screens. | The route inventory covers screen types. Combinations of data, permissions and assistive technology still need human review. |
| 12 | Concurrent owner and analyst cases and member-list requests check distinct session and CSRF values, role-specific access and selective logout. With browser executables, each role also runs in an isolated browser process. Only the two approved GET routes are forwarded to the disposable installation using its verified private CA. | Browser contexts use intercepted requests. The packaged Linux lab exercises direct native TLS separately. |
| 13 | Signed layout comparison below reports which structural dimensions changed, even when the reported title and link set are identical. | Offline analysis only. The local extension continues to stop on a changed title, heading sequence or link set during discovery. |
| 14 | Nine generated console layouts and 45 isolated changes run through the extension survey, layout guard and read-only candidate queue. The Linux Chrome job passes all 54 surveys to the production orientation classifier. It checks page families, ambiguity, unknown screens, exact candidates and absence of navigation or action authority. | The harness replaces the browser scripting bridge locally. No vendor is contacted or qualified. |
| 15 | Browser health includes a recovery checklist for lost replies, stale connections, renewed approval and missing coverage. The HTTPS journey verifies that the guidance renders. | No automatic replay or implied revocation. |
| 16 | The workbench lab records render-to-two-frames and Tab/Enter skip-to-two-frames milliseconds by screen and viewport. The same run separately measures paced HTTPS requests. | Browser observations are local samples with reduced motion. They exclude model latency and live vendor pages. |

## Reproduction

From the repository root, install the Python Playwright version used in the browser workflow and its Chromium runtime. Run with a writable temporary profile. Use the [development guide](GABRIEL_DEV_VERIFICATION.md) for image and browser inputs. The workbench lab requires a new private directory outside the checkout and removes its own Docker project. Protect that directory as it contains generated installation secrets.

```sh
python3 testing/gabriel_browser/native_package.py
python3 testing/gabriel_browser/activity_smoke.py "$CHROME"
python3 testing/gabriel_browser/activity_smoke.py "$BRAVE"
docker build -f gabriel/identity/Dockerfile --target production -t gabriel-browser-workbench .
IMAGE_ID="$(docker image inspect gabriel-browser-workbench --format '{{.Id}}')"
python3 testing/gabriel_browser/console_layouts.py "$CHROME" "$IMAGE_ID"
bash testing/gabriel_acceptance/audit_generated.sh "$(command -v python3)" "$CHROME"
python3 testing/gabriel_acceptance/measure_workbench.py "$NEW_DIRECTORY" "$IMAGE_ID" \
  --samples 20 --concurrency 3 --browser "$CHROME" --browser "$BRAVE"
```

The screen audit uses a disposable Docker project and PostgreSQL database. It collects generated HTTPS responses and targeted WSGI routes, including interrupted operations and access failures. The standalone model review and tool report use generated service results. The audit strips scripts and hidden input values, groups matching markup by control attributes, labels and text lengths, and renders each distinct state in a fresh offline browser page. CI retains only screen counts, missing screen names and check results. The separate 21-screen timing run measures interaction latency. Neither check certifies accessibility.

## Compare a layout with signed evidence

The layout is canonical UTF-8 JSON with sorted keys, compact separators and no trailing newline. Set `format` to `console-layout-v1` and `page` to the reviewed page type. The other fields are SHA-256 hex digests of ordered JSON arrays. Use identical extraction rules for both observations. The generated reference implementation in `testing/gabriel_browser/console_layouts.py` uses these dimensions.

| Field | Ordered values |
| --- | --- |
| controls | Element name, input type and declared role |
| visibility | Visibility flag for each control, followed by each link |
| permissions | Disabled, read-only and declared disabled state for each control |
| headings | Heading tag and heading text |
| navigation | Link destination, download flag and target |

Include the exact baseline file under its SHA-256 filename in the [signed console evidence](GABRIEL_OFFLINE_PROVENANCE.md). Add its digest to the packet's `evidence_digests` **before signing**. Run the following in the identity operator environment.

```sh
python3 -m gabriel.identity.console_compatibility "$EVIDENCE_DIRECTORY" \
  --policy "$POLICY" --trusted-policy-sha256 "$PINNED" --signatures "$SIGNATURES" \
  --baseline-digest "$LAYOUT_DIGEST" --observed "$NEW_PACKET" --layout "$NEW_LAYOUT"
```

Exit 2 rejects invalid evidence. Exit 3 means stop and retest because a packet or layout field changed. Exit 0 leaves manual approval outstanding. The observation has no independent signature and the result cannot activate a console.
