# Gabriel's blue-team learning and graduation criteria

Gabriel leads investigations. Each of 13 specialists owns a distinct role,
runs evidence-eligible checks, and can respond to a peer using only its own
results. The supervisor must consider alternative explanations, record
contradictions, request missing evidence and stop when access is withdrawn.
The original blind case remains a separate acceptance exercise. Its narrative,
answers and saved tables do not enter the training corpus.

See the [on-device trials](GABRIEL_DEVICE_TRIALS.md) for current results and the [earlier worker trials](GABRIEL_OFFLINE_WORKER_TRIALS.md) for the previous baseline.

## What the local build learns

The lead and 13 lightweight, in-process workers fit local text ranking models
on the 260 registered skill names, their titles and authored defensive lessons.
The role models order checks that deterministic input contracts have already
admitted. The lead ranks potential peers. Peers can return only a result
with an overlapping evidence reference or a distinct receipt for an unambiguous
shared subject. Sharing a source does not verify an entity or corroborate an incident. Ordering does not grant permissions, change
the verdict, or execute model output. The 13 workers share the application
process, with up to four jobs running concurrently. Optional on-device sessions choose bounded follow-up questions in the active Workbench. Incident classification remains experimental and separate.

A separate model can learn preferred handoffs when browser memory is enabled.
It refits from active, integrity-checked organization preferences on each
eligible decision. A training record is an explicitly reviewed preference
with a unique topic starting with `routing.` and a JSON array containing
`gabriel-route-v1`, the previous role, and the preferred next role.
The routine does not infer an analyst's approval from a completed search.
Only role identifiers are used as features. Current case examples, performance
tests, contradictory labels from a case and withdrawn records are excluded.
A preference needs four distinct contributing cases and at least 75% accuracy
when each case is held out in turn. It must beat the first displayed choice.
It may reorder already visible destinations. Pending questions and conflicting
alerts take priority. A held-out preference score measures agreement with
preferences, not whether the next step leads to a correct diagnosis.

The separate rule compiler reconstructs case-local comparisons from verified
evidence and retests them before reuse. An aggregate that raises a question
about remote access, a task, a share, a registry event or an archive cannot
establish misconduct or authorization. Local reviews show role coverage,
unavailable primary inputs, hypotheses and shared-source reviews separately.

## Graduation gates

| Gate | Evidence needed | Status |
| --- | --- | --- |
| Lead and worker assignments | One trained ranker per role, exact ownership for 20 catalog entries each, no added tool permissions | Local implementation and tests |
| Independent execution | Per-worker input filtering, traceable output, negative controls, separate failures and retry behavior | Local workers filter inputs and retry transient failures. On-device advice tested. Full model investigation and process isolation remain open |
| Skill utilization | On independent mixed cases, measure eligible, run, skipped and useful checks per role with an explanation for each miss | Partial. Registered and executed counts available. Input eligibility and usefulness need separate labels |
| Reusable learning | Rebuild without expired or revoked data, show improvement over an unchanged baseline on future unrelated cases | Preference withdrawal tested. Transfer to real investigations remains open |
| New skills | Identify a gap, author a read-only comparison, reject unsafe and misleading rules, apply passing rules, recheck on later evidence | Limited to typed comparisons. Cross-case skill promotion remains open |
| Model training | Evaluate versioned candidates, keep an untouched validation set, compare each role against baseline, support rollback | Local ranking retrains. Reviewed continuous learning is documented in [GABRIEL_CONTINUOUS_LEARNING.md](GABRIEL_CONTINUOUS_LEARNING.md). No foundation-model weight updates or automatic production promotion |
| Investigation quality | Independently label supporting, benign and contradictory examples. Measure false positives, missed incidents, justified abstention, time order, scope and evidence citation accuracy per role | Open. Do not reuse this development benchmark as qualification |
| General navigation | Demonstrate read-only multi-tab discovery, investigation, replanning, Stop and restart across unrelated interfaces | Synthetic browser checks only. Unseen platforms remain open |
| Blind graduation | Independently reconstruct the original case, identify affected entities, distinguish observed impact from unknowns and produce an evidence-backed report. Compare against sealed answers only after completion | Pending a separate live run. Keep live systems and cloud inference out of offline exercises |

## Development scorecard

Run `testing/gabriel_identity/team_benchmark.py` inside the local identity test
image. For this benchmark only, withhold catalog display titles from fitting
and give each title to the lead and separately to the correct worker.
The initial joint score was 217/260. Keeping role examples separate and
normalizing vocabulary raised it to 245/260. Further lessons and separating
skill names from lesson descriptions raised it to 250/260. A further teaching round using practice requests changed that score to 249/260. These scores come
from the same development set used to identify errors. Names and titles share
vocabulary. This is a routing diagnostic with no claim of incident accuracy.

| Specialist | Lead chose role | Worker chose skill | Both correct |
| --- | ---: | ---: | ---: |
| telemetry health | 20/20 | 20/20 | 20/20 |
| alert triage | 20/20 | 20/20 | 20/20 |
| incident scoping | 18/20 | 19/20 | 18/20 |
| threat intelligence | 20/20 | 20/20 | 20/20 |
| threat hunting | 20/20 | 20/20 | 20/20 |
| dfir evidence | 20/20 | 20/20 | 20/20 |
| detection engineering | 17/20 | 16/20 | 14/20 |
| exposure vulnerability | 20/20 | 20/20 | 20/20 |
| identity access | 20/20 | 20/20 | 20/20 |
| cloud supply chain | 20/20 | 17/20 | 17/20 |
| response remediation | 20/20 | 20/20 | 20/20 |
| recovery learning | 20/20 | 20/20 | 20/20 |
| malware memory exploit | 20/20 | 20/20 | 20/20 |
| **Total** | 255/260 | 252/260 | 249/260 |

### Incorrect or ambiguous selections

- `reconstruct_reported_remote_paths` received `threat_hunting` and `reconstruct_attack_chain`
- `review_incident_evidence_gaps` received `dfir_evidence` and `review_incident_evidence_gaps`
- `map_attack_coverage` received `threat_intelligence` and `map_attack_coverage`
- `evaluate_behavioral_rule` received `detection_engineering` and `review_detection_engine_drift`
- `review_detection_fixture_divergence` received `detection_engineering` and `prioritize_detection_gaps`
- `review_false_positive_fixtures` received `recovery_learning` and `review_false_positive_fixtures`
- `review_detection_thresholds` received `detection_engineering` and `abstained`
- `prioritize_detection_gaps` received `exposure_vulnerability` and `map_attack_coverage`
- `review_gcp_security_posture` received `cloud_supply_chain` and `review_aws_security_posture`
- `review_cloud_rbac_grants` received `cloud_supply_chain` and `review_kubernetes_security_posture`
- `review_cloud_audit_coverage` received `cloud_supply_chain` and `review_container_security`

## Transfer to analyst questions

The first 26 short requests in `team_transfer_exam.py` gave 17 correct
lead choices, 18 correct skill choices when given the correct worker and
16 correct pairs. After using the misses as teaching feedback, all 26
practice pairs were correct. This is practice performance only.

The second set used two different tasks per worker, written after the last fit.
The first attempt scored 12 correct role assignments, 15 correct skill choices
given the intended role, and 7 correct pairs. Keep this set out of future
training and use another sealed set before claiming generalization. Some tasks
are naturally ambiguous across specialties. Strict exact matching counts an
alternate role as a miss even when a second opinion might be useful.

The table below shows the first attempt on the second set. The last column
is the skill the designated worker selected, even if the lead chose another role.
The evaluation harness uses role and skill ranking alone. It does not authorize
or execute any proposed action.

| Expected worker | Expected check | Lead selected | Skill selected by designated worker |
| --- | --- | --- | --- |
| telemetry_health | monitor_endpoint_heartbeat_anomalies | telemetry_health | monitor_endpoint_heartbeat_anomalies |
| telemetry_health | verify_cloud_audit_logging_coverage | cloud_supply_chain | verify_cloud_audit_logging_coverage |
| alert_triage | correlate_attack_chain_alerts | alert_triage | correlate_attack_chain_alerts |
| alert_triage | review_alert_suppression_effectiveness | exposure_vulnerability | identify_multi_stage_incidents |
| incident_scoping | identify_initial_access_vector | incident_scoping | analyze_incident_entry_point |
| incident_scoping | estimate_attacker_dwell_time | exposure_vulnerability | reconstruct_attack_chain |
| threat_intelligence | analyze_ip_infrastructure_relationships | threat_intelligence | analyze_ip_infrastructure_relationships |
| threat_intelligence | assess_geopolitical_threat_context | response_remediation | assess_geopolitical_threat_context |
| threat_hunting | detect_unusual_process_parentage | incident_scoping | detect_unusual_process_parentage |
| threat_hunting | discover_shadow_it | dfir_evidence | abstained |
| dfir_evidence | coordinate_memory_dump_analysis | malware_memory_exploit | coordinate_memory_dump_analysis |
| dfir_evidence | review_container_forensic_collection | dfir_evidence | review_container_forensic_collection |
| detection_engineering | evaluate_correlation_rule | alert_triage | evaluate_correlation_rule |
| detection_engineering | review_detection_engine_drift | detection_engineering | audit_detection_versions |
| exposure_vulnerability | review_end_of_support | exposure_vulnerability | review_end_of_support |
| exposure_vulnerability | review_vulnerability_recurrence | exposure_vulnerability | review_patch_compliance |
| identity_access | review_mfa_coverage_bypass | dfir_evidence | abstained |
| identity_access | review_joiner_mover_leaver_access | identity_access | monitor_privileged_group_membership |
| cloud_supply_chain | analyze_sbom | incident_scoping | verify_software_signing |
| cloud_supply_chain | review_cloud_audit_coverage | dfir_evidence | review_cloud_audit_coverage |
| response_remediation | recommend_network_segmentation | malware_memory_exploit | recommend_network_segmentation |
| response_remediation | validate_response_authorization | response_remediation | validate_response_authorization |
| recovery_learning | revalidate_identity_after_compromise | incident_scoping | revalidate_identity_after_compromise |
| recovery_learning | improve_threat_hunting_playbook | recovery_learning | analyze_incident_lessons |
| malware_memory_exploit | review_memory_analysis_coverage | malware_memory_exploit | review_memory_analysis_coverage |
| malware_memory_exploit | review_malware_benign_lookalikes | cloud_supply_chain | review_malware_memory_artifacts |

## On-device comparison

The Mac classroom launches a clean local model process for each role choice
and for each designated worker question. It uses only the 26 synthetic
questions above and fixed role or skill options. No case records are passed.
The lead chose the intended role 10 times with role names alone and 13 times
with role descriptions. Workers selected 19 correct skills in each run.
Both choices were correct 9 times without descriptions and 11 times with them.
This comparison reuses the questions and cannot serve as independent qualification.
Keep the descriptions experimental until they beat the baseline on new data.

| Task | Intended role | Names only | With descriptions | Designated worker choice with descriptions |
| --- | --- | --- | --- | --- |
| monitor_endpoint_heartbeat_anomalies | telemetry_health | telemetry_health | dfir_evidence | monitor_endpoint_heartbeat_anomalies |
| verify_cloud_audit_logging_coverage | telemetry_health | telemetry_health | telemetry_health | verify_cloud_audit_logging_coverage |
| correlate_attack_chain_alerts | alert_triage | dfir_evidence | detection_engineering | correlate_attack_chain_alerts |
| review_alert_suppression_effectiveness | alert_triage | detection_engineering | detection_engineering | review_alert_suppression_effectiveness |
| identify_initial_access_vector | incident_scoping | dfir_evidence | incident_scoping | determine_incident_boundary |
| estimate_attacker_dwell_time | incident_scoping | dfir_evidence | detection_engineering | determine_incident_boundary |
| analyze_ip_infrastructure_relationships | threat_intelligence | detection_engineering | detection_engineering | analyze_ip_infrastructure_relationships |
| assess_geopolitical_threat_context | threat_intelligence | threat_intelligence | threat_intelligence | assess_geopolitical_threat_context |
| detect_unusual_process_parentage | threat_hunting | dfir_evidence | detection_engineering | detect_unusual_process_parentage |
| discover_shadow_it | threat_hunting | cloud_supply_chain | detection_engineering | detect_living_off_land_activity |
| coordinate_memory_dump_analysis | dfir_evidence | dfir_evidence | dfir_evidence | coordinate_memory_dump_analysis |
| review_container_forensic_collection | dfir_evidence | dfir_evidence | dfir_evidence | review_container_forensic_collection |
| evaluate_correlation_rule | detection_engineering | detection_engineering | detection_engineering | evaluate_correlation_rule |
| review_detection_engine_drift | detection_engineering | detection_engineering | detection_engineering | review_detection_fixture_divergence |
| review_end_of_support | exposure_vulnerability | exposure_vulnerability | exposure_vulnerability | review_end_of_support |
| review_vulnerability_recurrence | exposure_vulnerability | dfir_evidence | exposure_vulnerability | review_vulnerability_recurrence |
| review_mfa_coverage_bypass | identity_access | identity_access | identity_access | review_mfa_coverage_bypass |
| review_joiner_mover_leaver_access | identity_access | dfir_evidence | identity_access | review_joiner_mover_leaver_access |
| analyze_sbom | cloud_supply_chain | cloud_supply_chain | cloud_supply_chain | analyze_sbom |
| review_cloud_audit_coverage | cloud_supply_chain | detection_engineering | cloud_supply_chain | review_cloud_audit_coverage |
| recommend_network_segmentation | response_remediation | incident_scoping | incident_scoping | recommend_network_segmentation |
| validate_response_authorization | response_remediation | dfir_evidence | detection_engineering | review_response_sla |
| revalidate_identity_after_compromise | recovery_learning | dfir_evidence | dfir_evidence | revalidate_identity_after_compromise |
| improve_threat_hunting_playbook | recovery_learning | detection_engineering | detection_engineering | identify_recurring_incident_patterns |
| review_memory_analysis_coverage | malware_memory_exploit | dfir_evidence | dfir_evidence | review_memory_analysis_coverage |
| review_malware_benign_lookalikes | malware_memory_exploit | dfir_evidence | detection_engineering | review_memory_analysis_coverage |

## What to teach next

1. Distinguish collection and custody from analysis of the artifact itself.
2. Separate alert grouping, event correlation rules and threat hypotheses.
3. Ask which aspect of an ambiguous request matters before choosing between cloud configuration and telemetry health.
4. Compare ranked candidates with evidence permissions and evaluate abstention separately from a wrong selection.
5. Test with unrelated cases from independent authors. Keep these development exercises out of the final test set.

The earlier offline regression run passed 1,222 checks including catalog contracts,
role-specific evidence tests and disposable database checks. The synthetic
browser exercise also passed navigation, interruption, recovery and continuation.
These tests establish software behavior only. The team has not graduated.
