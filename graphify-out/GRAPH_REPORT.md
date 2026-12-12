# Graph Report - appsec-verifier  (2026-12-11)

## Corpus Check
- 245 files · ~849,278 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 19 file(s) not represented in the graph (top: (none) 7, .har 7, .lock 2)

## Summary
- 8480 nodes · 22620 edges · 327 communities (294 shown, 33 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 1753 edges (avg confidence: 0.87)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `83427fc9`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Agent tools tests
- test_hosts.py
- Request derivation tests
- SessionManager
- tools.py
- cli.py
- test_preflight_checks.py
- json
- test_evidence_review.py
- copy
- Proof of concept tests
- inconclusive_causes.py
- annotated_report.py
- Run budget and limits
- test_browser_login.py
- Run progress tests
- Endpoint
- report.py
- Console output tests
- threats
- Parallel execution deadlines
- Experiment tests
- Auth flow tests
- main
- Endpoint
- progress.py
- urllib_parse
- Browser live tests
- test_report.py
- existing_check
- Failure handling tests
- same_origin
- build_guided_parser
- Proof check tests
- test_priority1_coverage.py
- Test accounts
- presentation.py
- ProbeResult
- printable
- HTML login
- Guided run
- PoC render tests
- json
- DVWA weak crypto findings
- Guarded HTTP client and probes
- Tests existing record
- Tests host anthropic
- loop.py
- _login_ctx
- Verification
- proof.py
- Security assessment
- run_verification
- Tests technical review
- Limits
- test_browser_evidence.py
- Browser
- test_callback.py
- Security assessment (2)
- Cli
- Tests auth
- Security assessment dvwa standard 0.1.0
- os
- Tests earlier confirmations
- Security assessment.annotated
- Derivation
- Security assessment (3)
- test_source_reader.py
- _confirm
- Security assessment (4)
- Container
- Tests container image
- RunProgress
- steps.py
- Proof shape gaps 2026 11 10
- Tests guided
- test_priority1_coverage.py
- test_annotated_report.py
- Anthropic model catalog
- Security assessment dvwa standard 0.1.0 (2)
- evidence_review.py
- test_access_without_credentials.py
- Security assessment.annotated (2)
- hosts.py
- Security assessment dvwa standard 0.1.0 (3)
- AGENTS
- test_cost_followup.py
- Model catalog
- Security assessment dvwa standard 0.1.0 (4)
- Security assessment (5)
- Paste
- intrusive
- test_engine_error_confirms_nosql_injection
- Security assessment (6)
- Security assessment dvwa standard 0.1.0 (5)
- Security assessment dvwa standard 0.1.0 (6)
- Container (2)
- test_container_smoke.py
- source_registrations
- httpx_transport.py
- Security assessment (7)
- Scope
- Tests name test
- test_scope_guard.py
- test_review_images.py
- Tests login program
- test_actionlog.py
- _inj_ctx
- Security assessment (8)
- Security assessment.annotated (3)
- Genericity review handoff 2026 11 12
- Security assessment.annotated (4)
- Security assessment.annotated (5)
- test_progress.py
- Run 144 access control proof gap 2026 11 22
- verification.yaml
- test_url_scope.py
- Write prompt
- Security assessment dvwa standard 0.1.0 (7)
- Tests budget prompt
- parametrize
- Evidence verification handoff 2026 11 08
- fixed
- Security assessment dvwa standard 0.1.0 (8)
- Guard hardening handoff 2026 11 07
- with
- Tests preflight
- How verification works
- Console.log
- Security assessment (9)
- Security assessment.annotated (6)
- Scope (2)
- _build_planner_factory
- Verification simplification plan 2026 11 10
- Findings: why results stay inconclusive, and where to go next (2026-12-10)
- Loader
- Progress (2)
- same_origin
- _ctx
- Tests rating
- Transport
- Tests screenshot credentials
- Access control proofs handover 2026 11 22
- Tests identities preflight
- Conftest
- VER-030: Safe mode is the default
- test_verification_flow.py
- Security assessment dvwa standard 0.1.0 (9)
- Security assessment.annotated (7)
- execution_deadline
- test_inconclusive_causes.py
- Security assessment.annotated (8)
- Security assessment.annotated (9)
- Recorder
- Security assessment.annotated (10)
- VER-016: Handle test credentials as secrets
- BrowserUnavailable
- test_result_times.py
- test_cost_followup.py
- Security assessment (10)
- Security assessment dvwa standard 0.1.0 (10)
- VER-010: Prove access-control findings by comparison
- Security assessment (11)
- Security assessment (12)
- Security assessment (13)
- Security assessment dvwa standard 0.1.0 (11)
- Security assessment dvwa standard 0.1.0 (12)
- Security assessment dvwa standard 0.1.0 (13)
- Security assessment.annotated (11)
- Security assessment.annotated (12)
- Security assessment.annotated (13)
- AGENTS.md: maintainer and coding-agent instructions
- browser.py
- model_configuration
- Security assessment dvwa standard 0.1.0 (14)
- appsec_verifier/__init__.py
- Handover: fewer inconclusive results (2026-12-09)
- Security assessment.annotated (14)
- results
- to_html
- Limits
- Security assessment (15)
- Verification (4)
- Verification (5)
- Verifiable cwes
- SourceReader
- Security assessment dvwa standard 0.1.0 (15)
- Identities
- Handler
- Verification (6)
- Identities (2)
- Dependabot
- Tests guided (2)
- test_search_masks_only_the_files_that_hold_the_string
- Security assessment (16)
- Identities (3)
- Tests guided (3)
- Security assessment (17)
- endpoints.py
- Security assessment (19)
- Security assessment dvwa standard 0.1.0 (16)
- Security assessment dvwa standard 0.1.0 (17)
- Security assessment dvwa standard 0.1.0 (18)
- Security assessment.annotated (15)
- Security assessment.annotated (16)
- live
- interactive.py
- Continuous control (VER-036): deadlines before each call, request must match assessed/declared/derived route, source route registrations, page-script file path rule (VER-056), prerequisite reads, repetition budget per accepted plan, stagnation stops
- Security assessment (20)
- _system
- Security assessment dvwa standard 0.1.0 (19)
- Security assessment dvwa standard 0.1.0 (20)
- Security assessment dvwa standard 0.1.0 (21)
- auth
- Verification (9)
- auth
- Tests guided (4)
- dry
- test_several_repositories.py
- test_own_access.py
- test_result_times.py
- .headers
- Security assessment dvwa standard 0.1.0 (22)
- Security assessment dvwa standard 0.1.0 (23)
- Security assessment (22)
- Security assessment (23)
- Security assessment.annotated (17)
- HostReply
- model_data
- verdict_sentence
- env
- hashlib
- Security assessment (27)
- injection_check
- evidence_verifier
- Security assessment dvwa standard 0.1.0 (24)
- Security assessment dvwa standard 0.1.0 (25)
- Security assessment dvwa standard 0.1.0 (26)
- Security assessment dvwa standard 0.1.0 (27)
- Security assessment dvwa standard 0.1.0 (28)
- Security assessment dvwa standard 0.1.0 (29)
- Security assessment dvwa standard 0.1.0 (30)
- Security assessment dvwa standard 0.1.0 (31)
- Security assessment dvwa standard 0.1.0 (32)
- Security assessment dvwa standard 0.1.0 (33)
- Security assessment dvwa standard 0.1.0 (34)
- Security assessment dvwa standard 0.1.0 (35)
- Security assessment dvwa standard 0.1.0 (36)
- Security assessment (30)
- stride_analyzer
- xss_frame
- Security assessment (33)
- finding_ref
- Security assessment (35)
- e2e.yml
- Security assessment.annotated (18)
- Security assessment.annotated (19)
- Security assessment.annotated (20)
- Security assessment.annotated (21)
- Security assessment.annotated (22)
- Security assessment.annotated (23)
- Security assessment.annotated (24)
- Security assessment.annotated (25)
- Security assessment.annotated (26)
- Security assessment.annotated (27)
- Security assessment.annotated (28)
- plan
- Security assessment dvwa standard 0.1.0 (37)
- Security assessment dvwa standard 0.1.0 (38)
- Security assessment dvwa standard 0.1.0 (39)
- Security assessment dvwa standard 0.1.0 (40)
- Security assessment dvwa standard 0.1.0 (41)
- End-to-end PoCs
- Security assessment.annotated (29)
- Security assessment.annotated (30)
- Security assessment.annotated (31)
- Security assessment.annotated (32)
- Security assessment.annotated (33)
- _CodeMarks
- evidence
- live
- ._check_steering
- check
- VER-011: Prove injection without exfiltration
- ._billed_call
- idor-orders/poc.sh
- Security assessment.annotated (34)
- Security assessment.annotated (35)
- Requirements (6)
- Requirements (7)
- Requirements (8)
- Requirements (9)
- juice-shop/poc.sh
- _StatusGuard
- Requirements for AppSec Verifier (requirements.md)
- run_poc.sh
- steps
- LoopbackReceiver
- _Forms
- test_planning_changes.py
- _isolation_problem
- on
- preparation_endpoints
- planning
- eligibility
- target_location
- timing
- test_the_request_hint_names_a_scope_entry_only_where_one_can_name_the_request
- test_preflight_shows_the_plan_of_an_intrusive_run_when_asked
- check
- test_without_output_an_existing_report_is_not_asked_about
- test_without_a_terminal_an_existing_report_is_left_to_verify
- test_access_control_asks_neither_rules_nor_records
- CLAUDE.md
- test_endpoints.py

## God Nodes (most connected - your core abstractions)
1. `Resp` - 233 edges
2. `ToolError` - 189 edges
3. `AgentTools` - 185 edges
4. `AgentProbe` - 181 edges
5. `Limits` - 166 edges
6. `replace()` - 145 edges
7. `RunBudget` - 143 edges
8. `_ctx()` - 143 edges
9. `ProbeResult` - 141 edges
10. `Endpoint` - 128 edges

## Surprising Connections (you probably didn't know these)
- `Rejected, with reasons` --references--> `_seed()`  [INFERRED]
  docs/internal/analysis/browser-login-handover-2026-12-06.md → appsec_verifier/agent/prompts.py
- `Next steps` --references--> `negative_ready()`  [INFERRED]
  docs/internal/analysis/inconclusive-causes-handover-2026-12-09.md → appsec_verifier/agent/proof.py
- `Results so far (Juice Shop, safe mode, Sonnet 5.5)` --references--> `negative_ready()`  [INFERRED]
  docs/internal/analysis/inconclusive-causes-handover-2026-12-09.md → appsec_verifier/agent/proof.py
- `The runs` --references--> `negative_ready()`  [INFERRED]
  docs/internal/analysis/inconclusive-findings-2026-12-10.md → appsec_verifier/agent/proof.py
- `What changed (pull request #6)` --references--> `negative_ready()`  [INFERRED]
  docs/internal/analysis/inconclusive-findings-2026-12-10.md → appsec_verifier/agent/proof.py

## Import Cycles
- 2-file cycle: `appsec_verifier/auth/program.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/program.py`
- 2-file cycle: `appsec_verifier/auth/interactive.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/interactive.py`
- 3-file cycle: `appsec_verifier/auth/html_login.py -> appsec_verifier/auth/program.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/html_login.py`

## Hyperedges (group relationships)
- **Anyone can become administrator (missing authorization and mass assignment)** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_033, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_034, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_035, examples_dvwa_security_assessment_dvwa_standard_0_1_0_ac_t_002, examples_dvwa_security_assessment_dvwa_standard_0_1_0_ac_t_004 [EXTRACTED 1.00]
- **Findings tested by the AppSec Verifier in safe mode** — examples_juice_shop_result_security_assessment_annotated_f_001, examples_juice_shop_result_security_assessment_annotated_f_004, examples_juice_shop_result_security_assessment_annotated_f_033, examples_juice_shop_result_security_assessment_annotated_f_034, examples_juice_shop_result_security_assessment_annotated_f_039, examples_juice_shop_result_security_assessment_annotated_f_058, examples_juice_shop_result_security_assessment_annotated_f_060, examples_juice_shop_result_security_assessment_annotated_f_069, examples_juice_shop_result_security_assessment_annotated_dynamic_verification [EXTRACTED 1.00]
- **Hardcoded secrets in source (W-005)** — examples_dvwa_security_assessment_f_009, examples_dvwa_security_assessment_f_011, examples_dvwa_security_assessment_f_012, examples_dvwa_security_assessment_f_024, examples_dvwa_security_assessment_f_027, examples_dvwa_security_assessment_f_053, examples_dvwa_security_assessment_f_055, examples_dvwa_security_assessment_w_005 [EXTRACTED 1.00]
- **JWT forgery chain: hardcoded signing key plus unpinned algorithm** — examples_juice_shop_result_security_assessment_annotated_f_048, examples_juice_shop_result_security_assessment_annotated_f_078, examples_juice_shop_result_security_assessment_annotated_w_046, examples_juice_shop_result_security_assessment_annotated_w_003, examples_juice_shop_result_security_assessment_annotated_m_065, examples_juice_shop_result_security_assessment_annotated_m_091, examples_juice_shop_result_security_assessment_annotated_ac_t_005, examples_juice_shop_result_security_assessment_annotated_ac_t_003 [EXTRACTED 1.00]
- **Login tokens can be forged (hardcoded keys and weak token encryption)** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_009, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_011, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_028, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_005, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_006 [EXTRACTED 1.00]
- **Code-checked proof requirements per finding class (VER-009 to VER-013)** — requirements_ver_009, requirements_ver_010, requirements_ver_011, requirements_ver_012, requirements_ver_013 [EXTRACTED 1.00]
- **Registration role mass-assignment cluster (findings, fixes, abuse cases)** — examples_juice_shop_result_security_assessment_annotated_f_066, examples_juice_shop_result_security_assessment_annotated_f_067, examples_juice_shop_result_security_assessment_annotated_f_068, examples_juice_shop_result_security_assessment_annotated_m_079, examples_juice_shop_result_security_assessment_annotated_m_080, examples_juice_shop_result_security_assessment_annotated_m_081, examples_juice_shop_result_security_assessment_annotated_ac_t_004, examples_juice_shop_result_security_assessment_annotated_ac_b_002, examples_juice_shop_result_security_assessment_annotated_w_008 [EXTRACTED 1.00]
- **Server takeover through command injection and request-controlled eval** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_007, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_032, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_001, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_009 [EXTRACTED 1.00]
- **One agent step: model proposal, controller, scope check, then proof check of the verdict** — docs_how_verification_works_one_call_per_step, docs_how_verification_works_controller, docs_how_verification_works_scope_check, docs_how_verification_works_verdict_proof_check [EXTRACTED 1.00]
- **Verified attack chain AC-T-002 (cookie-driven IDOR then mass assignment)** — examples_dvwa_security_assessment_f_034, examples_dvwa_security_assessment_f_035, examples_dvwa_security_assessment_ac_t_002, examples_dvwa_security_assessment_m_044, examples_dvwa_security_assessment_m_045 [EXTRACTED 1.00]
- **Safety invariants of the Verifier that must not be weakened** — agents_inv_guarded_http, agents_inv_limits_in_code, agents_inv_agent_tools_confined, agents_inv_safe_mode_default, agents_inv_secrets_not_stored, agents_inv_credentials_dropped_on_redirect, agents_inv_model_hosts_only_plan, agents_inv_proof_browser_isolated, agents_inv_callback_listener_loopback, agents_inv_confirmed_needs_code_proof, agents_inv_missing_scope_blocks_run [EXTRACTED 1.00]
- **XSS from missing output encoding (W-004)** — examples_dvwa_security_assessment_f_001, examples_dvwa_security_assessment_f_019, examples_dvwa_security_assessment_f_044, examples_dvwa_security_assessment_f_045, examples_dvwa_security_assessment_f_046, examples_dvwa_security_assessment_f_047, examples_dvwa_security_assessment_f_048, examples_dvwa_security_assessment_f_049, examples_dvwa_security_assessment_f_050, examples_dvwa_security_assessment_w_004 [EXTRACTED 1.00]
- **Analyses where a real injection weakness fails to fit a proof form or the cheapest form is skipped** — docs_internal_analysis_boolean_sqli_collection_sink_2026_11_10_problem, docs_internal_analysis_injection_proof_form_selection_2026_11_21_root_cause, docs_internal_analysis_proof_shape_gaps_2026_11_10_gap_auth_state, docs_internal_analysis_proof_shape_gaps_2026_11_10_gap_blind, docs_internal_analysis_unverified_findings_juice_std3_2026_11_21_t035_operator_probe, docs_internal_analysis_evidence_verification_handoff_2026_11_08_injection_misclassification [INFERRED 0.75]
- **Run safety boundary controls (scope, confirmation, mode, limits, confinement)** — requirements_ver_001, requirements_ver_002, requirements_ver_014, requirements_ver_015, requirements_ver_017, requirements_ver_018, requirements_ver_030, requirements_ver_036 [INFERRED 0.85]
- **Evidence recording, presentation and review chain** — requirements_ver_034, requirements_ver_035, requirements_ver_059, requirements_ver_042, requirements_ver_022 [INFERRED 0.95]

## Communities (327 total, 33 thin omitted)

### Community 0 - "Agent tools tests"
Cohesion: 0.03
Nodes (118): AgentTools, replace_marker(), _hide(), _auth_tools(), _ctx(), FakeListener, LoginResp, _oob_tools() (+110 more)

### Community 1 - "test_hosts.py"
Cohesion: 0.04
Nodes (88): HostPlanner, prompt(), system_prompt(), test_all_five_hosts_forward_review_schema_without_enabling_tools(), _calls_together(), one(), CappedHost, _CappedHost (+80 more)

### Community 2 - "Request derivation tests"
Cohesion: 0.06
Nodes (88): _seed(), ToolError, client(), test_a_document_base_is_respected_and_conflicting_documents_stay_unresolved(), test_another_source_file_or_route_family_supplies_no_authority(), test_browser_source_can_supply_a_missing_request_and_reach_a_checked_proof(), target(), test_client_requests_do_not_expand_the_operator_scope() (+80 more)

### Community 3 - "SessionManager"
Cohesion: 0.05
Nodes (12): is_html(), _account(), AuthError, _json(), _locked(), plain_word(), _secret_vars(), Session (+4 more)

### Community 4 - "tools.py"
Cohesion: 0.03
Nodes (54): exposure_check(), matches(), artifact(), declaration(), followup(), covers(), refused_write(), agent_controls() (+46 more)

### Community 5 - "cli.py"
Cohesion: 0.04
Nodes (58): handler_of(), describe(), can_prompt(), _access_setup_hints(), _accounts_note(), _assessment_check(), _assessment_summary(), _auto_callback() (+50 more)

### Community 6 - "test_preflight_checks.py"
Cohesion: 0.04
Nodes (70): AssessmentError, _load_yaml(), read_assessment(), check_source(), held(), check_target(), generation_test(), _budget() (+62 more)

### Community 7 - "json"
Cohesion: 0.03
Nodes (64): access_observations(), boolean_classes(), name_failed(), token(), evidence_name(), _answer_difference(), _as_bytes(), _attach() (+56 more)

### Community 8 - "test_evidence_review.py"
Cohesion: 0.11
Nodes (43): review_finding(), issue(), pair(), factory(), Planner, png(), revision(), test_a_failed_host_call_names_its_fixed_reason_in_the_review_status() (+35 more)

### Community 9 - "copy"
Cohesion: 0.16
Nodes (14): plan(), test_a_plan_its_schema_refuses_also_names_a_missing_observation(), test_a_mismatched_path_input_names_the_declared_template_and_input(), test_a_template_style_placeholder_is_refused_with_the_forms_that_work(), test_ambiguous_path_binding_is_rejected_at_declaration(), test_mismatched_operator_contract_refuses_path_input(), test_path_control_is_encoded_and_the_guard_sees_the_final_destination(), test_path_observations_only_change_one_declared_input() (+6 more)

### Community 10 - "Proof of concept tests"
Cohesion: 0.06
Nodes (48): complementary(), latest_plan(), by_role(), _declared_resource(), difference(), exchange_document(), headline(), _input_name() (+40 more)

### Community 11 - "inconclusive_causes.py"
Cohesion: 0.08
Nodes (16): main(), group_of(), main(), cause(), classify(), _from_log(), _is_control(), main() (+8 more)

### Community 12 - "annotated_report.py"
Cohesion: 0.05
Nodes (45): _after_heading(), _anchor(), annotate_html(), annotate_report(), _cell(), copy_figures(), _counts(), _data_uri() (+37 more)

### Community 13 - "Run budget and limits"
Cohesion: 0.05
Nodes (15): LimitExceeded, test_no_other_limit_is_raised_by_the_question(), FakeClock, test_cli_blocks_on_an_invalid_limit_before_contact(), test_defaults_load_from_data_file(), test_invalid_limits_are_refused(), test_overrides_apply(), test_pace_spaces_requests_at_the_rate() (+7 more)

### Community 14 - "test_browser_login.py"
Cohesion: 0.05
Nodes (35): proxy_settings(), Browser, Context, cookie(), FakeHost, Http, Launcher, manager() (+27 more)

### Community 15 - "Run progress tests"
Cohesion: 0.09
Nodes (49): ProbeResult, run(), _category_plan(), Clock, _plan(), _rows(), test_a_changed_rating_follows_the_verdict_and_an_unchanged_one_is_not_shown(), test_a_checked_proof_stands_out_with_what_it_showed() (+41 more)

### Community 16 - "Endpoint"
Cohesion: 0.04
Nodes (72): _clip(), Controller, _failure_key(), existing_collection(), Endpoint, test_an_exposure_finding_compares_any_path_of_its_route_but_reads_none_itself(), context(), ExecutingBrowser (+64 more)

### Community 17 - "report.py"
Cohesion: 0.05
Nodes (47): category(), proof_shown(), _anchor(), _application(), _category(), _code(), _declared_variant(), _details() (+39 more)

### Community 18 - "Console output tests"
Cohesion: 0.04
Nodes (42): _facts(), _results(), need(), result(), _verify_summary(), console_log(), color_enabled(), logo() (+34 more)

### Community 19 - "threats"
Cohesion: 0.06
Nodes (34): file, line, meta, analyst, generated, mode, project, project_description (+26 more)

### Community 20 - "Parallel execution deadlines"
Cohesion: 0.11
Nodes (21): _console(), _plan(), Probe, _run(), _summary(), test_a_confirmed_findings_further_variants_come_after_the_other_findings(), test_a_finding_is_tested_after_the_finding_it_depends_on(), work() (+13 more)

### Community 21 - "Experiment tests"
Cohesion: 0.06
Nodes (49): engine_error_signature(), _error_probe_check(), assessment_errors(), context_errors(), access_history(), boolean_history(), check(), _coerced() (+41 more)

### Community 22 - "Auth flow tests"
Cohesion: 0.08
Nodes (38): s256(), check_accounts(), Clock, _code_flow(), _device(), FakeReceiver, jwt(), mgr() (+30 more)

### Community 23 - "main"
Cohesion: 0.05
Nodes (46): _default_output(), main(), data_base(), hold_run(), in_progress(), latest_run(), _lock(), _mkdir_private() (+38 more)

### Community 24 - "Endpoint"
Cohesion: 0.06
Nodes (31): _blocker(), _plan(), test_a_class_without_its_proof_prerequisite_is_not_tested(), test_a_contract_declares_how_the_proof_reaches_the_input(), test_a_finding_with_declared_variants_groups_them_under_one_header(), test_a_finding_without_any_route_is_tested_only_with_the_source(), test_a_read_variant_that_lists_state_change_is_not_tested_in_safe_mode(), test_an_injection_finding_with_a_read_request_is_tested_without_a_scope_contract() (+23 more)

### Community 25 - "progress.py"
Cohesion: 0.08
Nodes (11): _action(), _clip(), _control_value(), duration(), _experiment_title(), _line(), _outcome(), _proof_words() (+3 more)

### Community 26 - "urllib_parse"
Cohesion: 0.04
Nodes (36): access_rule(), _compared(), established_restriction(), finding_restriction(), operator_restriction(), require_restriction(), restriction(), rule_requests() (+28 more)

### Community 27 - "Browser live tests"
Cohesion: 0.06
Nodes (29): marker_expression(), capture_masked(), _check(), Target, test_a_blocked_payload_that_broke_its_html_context_is_marked_but_not_executed(), test_a_dialog_over_the_payload_is_hidden_for_the_screenshot_and_named(), test_a_page_script_that_never_returns_ends_the_check_with_the_proof_kept(), test_a_page_that_opens_a_websocket_is_checked_without_hanging() (+21 more)

### Community 28 - "test_report.py"
Cohesion: 0.05
Nodes (54): _analyzer_report(), annotate_assessment(), _pointers(), _tested_scope(), write_reports(), write_text_atomically(), test_the_report_says_why_a_comparison_has_its_verdict(), target() (+46 more)

### Community 29 - "existing_check"
Cohesion: 0.27
Nodes (8): existing_check(), answered(), listed(), names_only(), own_record(), owns(), _json_values(), _names()

### Community 30 - "Failure handling tests"
Cohesion: 0.04
Nodes (57): _marker_note(), HttpxTransport, ResponseTooLarge, Checked, _dynamic(), FakeHost, InterruptedAtT3, _plans() (+49 more)

### Community 31 - "same_origin"
Cohesion: 0.10
Nodes (13): _arguments(), candidates(), declarations(), _Document, document_bases(), _literal(), _object(), _url() (+5 more)

### Community 32 - "build_guided_parser"
Cohesion: 0.13
Nodes (9): _add_account_options(), _add_run_options(), build_guided_parser(), build_parser(), _days(), _Parser, _wrap(), test_the_documented_aliases_still_work() (+1 more)

### Community 33 - "Proof check tests"
Cohesion: 0.05
Nodes (66): injection_ready(), _observe_or_absent(), negative_ready(), proof_ready(), Causes, Full run of 2026-12-10 (Verifier d213dcd8), Measurement: why the variants of a current Juice Shop run end inconclusive (2026-12-09), Not measured (+58 more)

### Community 34 - "test_priority1_coverage.py"
Cohesion: 0.20
Nodes (12): resource(), run_access(), target(), test_auth_followup_refuses_redirects_bad_tokens_and_scope_or_budget_bypasses(), target(), test_dynamic_answers_require_declared_marker_and_real_control(), test_exposure_declarations_fail_closed(), test_login_bypass_requires_positive_access_and_denied_controls() (+4 more)

### Community 35 - "Test accounts"
Cohesion: 0.06
Nodes (40): account_identities(), AccountError, choose_fields(), _default_port(), login_entry_points(), parse_account(), resolve_login_url(), same_host() (+32 more)

### Community 36 - "presentation.py"
Cohesion: 0.06
Nodes (35): redirect_host(), _code_excerpt(), _focus(), head_html(), _image_request(), _marked(), _raw_request(), _raw_response() (+27 more)

### Community 37 - "ProbeResult"
Cohesion: 0.11
Nodes (26): default_registry(), ProbeRegistry, test_runner_groups_variants_and_report_matches_schema(), test_runner_stops_later_tests_after_review_budget_limit(), _plan(), _run(), test_a_confirmed_variant_ends_the_findings_other_variants(), run() (+18 more)

### Community 38 - "printable"
Cohesion: 0.20
Nodes (12): _count(), _entries(), _field(), find_runs(), _listing(), _meta(), _read(), _remove() (+4 more)

### Community 39 - "HTML login"
Cohesion: 0.08
Nodes (28): find_form(), _Forms, keep_cookies(), LoginForm, submission(), Dvwa, manager(), test_a_form_found_from_the_target_url_may_post_anywhere_on_its_origin_but_no_further() (+20 more)

### Community 40 - "Guided run"
Cohesion: 0.06
Nodes (31): clean(), _session_roles(), _severity_role(), _spans_whole(), _test_cases(), limitations(), request(), variant_request() (+23 more)

### Community 41 - "PoC render tests"
Cohesion: 0.08
Nodes (51): test_the_explanation_leads_the_report_labelled_as_the_agents_and_stays_text(), _ctx(), _doc(), _get(), _har(), _html(), Planner, RenderBrowser (+43 more)

### Community 42 - "json"
Cohesion: 0.08
Nodes (36): Browser, _good(), _p(), _probe(), _recorded(), transport(), _row(), test_a_cited_step_that_sent_nothing_need_not_and_cannot_be_listed() (+28 more)

### Community 43 - "DVWA weak crypto findings"
Cohesion: 0.09
Nodes (53): Finding class: Cryptographic Failures, Control 6.2.1 User Registration (Missing), Control category 6.9 Cryptography Secrets and Data Protection (Unsafe), Control 6.9.1 Database credential management (Weak), Control 6.9.2 API token encryption key management (Unsafe), Control 6.9.3 Password Hashing and Credential Storage (Unsafe), CWE-1391, CWE-321 (+45 more)

### Community 44 - "Guarded HTTP client and probes"
Cohesion: 0.10
Nodes (26): AgentProbe, _ctx(), _idor_run(), Resp, ScriptedPlanner, test_a_stopping_limit_is_logged(), test_a_verdict_that_breaks_its_schema_goes_back_and_the_corrected_one_counts(), test_a_verdict_that_stays_invalid_never_confirms() (+18 more)

### Community 45 - "Tests existing record"
Cohesion: 0.07
Nodes (31): card_context(), cards(), transport(), context(), document(), requester(), run(), Run160 (+23 more)

### Community 46 - "Tests host anthropic"
Cohesion: 0.14
Nodes (25): APITimeoutError, _ctx(), FakeClient, _full_ctx(), _host(), _msg(), Resp, StatusError (+17 more)

### Community 47 - "loop.py"
Cohesion: 0.06
Nodes (35): apply_intent_review(), _access_proof(), access_proof_reads(), control_failed(), plan_view(), proof_steps(), reference_unavailable(), ask_presentation() (+27 more)

### Community 48 - "_login_ctx"
Cohesion: 0.07
Nodes (22): _login_ctx(), _login_field_plan(), _login_plan(), _login_target(), _pin(), _stack_trace_login_target(), target(), _stops() (+14 more)

### Community 49 - "Verification"
Cohesion: 0.04
Nodes (48): at, confirmed, mode, authenticated, role, cost_limit_usd, max_attempts, max_calls (+40 more)

### Community 50 - "proof.py"
Cohesion: 0.06
Nodes (34): selected_observation(), access_check(), auth_artifact_check(), callback_injection_check(), complete_experiment_citations(), experiment_groups(), experiment_steps(), injection_proof() (+26 more)

### Community 51 - "Security assessment"
Cohesion: 0.09
Nodes (46): AC-T-006: Remote Code Execution via Server-Side Injection, C-03 DVWA REST API, §6.10 File Parser and Outbound Request Controls (Weak), CWE-200 Exposure of Sensitive Information, CWE-209 Error Message Information Exposure, CWE-22 Path Traversal, CWE-434 Unrestricted Upload of File with Dangerous Type, CWE-601 Open Redirect (+38 more)

### Community 52 - "run_verification"
Cohesion: 0.06
Nodes (27): stop_running(), evidence_id(), new_marker(), _ServerV6, provenance(), MainThread, MainThreadBrowser, _coverage() (+19 more)

### Community 53 - "Tests technical review"
Cohesion: 0.13
Nodes (36): Host, attempt(), conclusion(), consider(), question(), redirect_target(), target(), reviewer() (+28 more)

### Community 54 - "Limits"
Cohesion: 0.04
Nodes (62): _generation_budget(), Limits, RunBudget, FindingPlan, ScopeGuard, GuardedHttpClient, ProbeContext, test_a_privileged_account_never_writes() (+54 more)

### Community 55 - "test_browser_evidence.py"
Cohesion: 0.08
Nodes (23): _body(), _content_type(), entry(), _is_text(), _phrase(), setup_capture(), test_an_executed_xss_with_its_screenshot_is_not_called_without_one(), test_another_page_replaces_only_the_live_screenshot_and_joins_the_har() (+15 more)

### Community 56 - "Browser"
Cohesion: 0.10
Nodes (7): _leave_unconnected(), mask_credentials(), keep(), on_route(), mark(), _quietly(), test_the_application_screenshot_takes_the_name_and_other_images_say_what_they_show()

### Community 57 - "test_callback.py"
Cohesion: 0.06
Nodes (23): CallbackListener, CallbackUnavailable, State of the branch, Fakten zur Umgebung (Cloud-Session), Handover: Verifier gegen Test-Apps verbessern, Kommunikation, Offen und blockiert, Was gebaut ist (`e2e/`, siehe `e2e/README.md`) (+15 more)

### Community 58 - "Security assessment (2)"
Cohesion: 0.12
Nodes (42): AC-T-005: Authentication Bypass via Exposed Secret Material, §6.9 Cryptography Secrets and Data Protection (Unsafe), §6.9.1 Database credential management (Weak), §6.9.2 API token encryption key management (Unsafe), CWE-321 Use of Hard-coded Cryptographic Key, CWE-327 Broken or Risky Cryptographic Algorithm, CWE-328 Use of Weak Hash, CWE-330 Use of Insufficiently Random Values (+34 more)

### Community 59 - "Cli"
Cohesion: 0.07
Nodes (43): docs/cli.md: command guide (commands, options, scope and identities files, what a run produces), Access control assumptions: no login must not get data, one account must not touch another record, normal account must not get admin answer; --declared-access-only, access_rules: per request who may use it (owner, signed-in, admin, anyone); comparison confirms only when access breaks the rule, Commands table: guided run, verify, preflight, scope, export, runs, update and what each contacts, Console output columns and events (start, agent, step, refused, limit, check, result, img, rating, done), Exit codes: 0 all tested, 2 not started, 3 limit reached, 130 Ctrl-C, export command: convert verification.yaml into analyzer-verification.json (Analyzer does not read it), Files a run writes: verification.md/.yaml, agent-log.jsonl, evidence/ HAR, failed-findings.json, console.log, annotated copies (+35 more)

### Community 60 - "Tests auth"
Cohesion: 0.09
Nodes (22): FakeResp, FakeTransport, _mgr(), test_a_page_with_a_user_name_may_reach_a_model_and_one_with_a_password_may_not(), test_a_password_that_is_a_plain_word_is_masked_only_where_it_stands_as_a_value(), test_a_placeholder_names_the_account_and_the_kind_of_the_secret(), test_a_placeholder_says_what_it_hides_without_telling_more(), test_a_token_that_is_not_a_word_stays_masked_in_any_text() (+14 more)

### Community 61 - "Security assessment dvwa standard 0.1.0"
Cohesion: 0.10
Nodes (37): A3 Supply-Chain / Build Attacker, C-02 CI/CD Pipeline, Finding class: Missing Audit Logging & Accountability, Finding class: Supply-Chain Integrity, Control category 6.11 Operations Runtime and Supply Chain Controls (Unsafe), Control 6.11.2 CI workflow action pinning and permissions (Weak), Control 6.11.3 Static analysis (CodeQL) in CI (Adequate), Control 6.11.4 Secret handling in workflows (Unsafe) (+29 more)

### Community 62 - "os"
Cohesion: 0.04
Nodes (38): _communicate_bounded(), run_process(), _stop_group(), _read(), run_program(), _stop(), update_installation(), UpdateError (+30 more)

### Community 63 - "Tests earlier confirmations"
Cohesion: 0.10
Nodes (24): _body(), _clean(), earlier_confirmations(), for_prompt(), _hint(), _key(), plan_key(), _read() (+16 more)

### Community 64 - "Security assessment.annotated"
Cohesion: 0.05
Nodes (40): abuse_cases, attack_surface, components, instances, mitigations, threats, threats, changelog (+32 more)

### Community 65 - "Derivation"
Cohesion: 0.10
Nodes (20): _declarations(), _declared(), derive(), _hinted(), _included_pages(), _join(), _methods(), _normalise() (+12 more)

### Community 66 - "Security assessment (3)"
Cohesion: 0.13
Nodes (38): A3 Supply-Chain / Build Attacker, C-02 CI/CD Pipeline, §6.11 Operations Runtime and Supply Chain Controls (Unsafe), §6.11.1 Database network isolation and persistence (Partial), §6.11.2 CI workflow action pinning and permissions (Weak), §6.11.3 Static analysis (CodeQL) in CI (Adequate), §6.11.4 Secret handling in workflows (Unsafe), §6.11.5 Container image build hardening (Weak) (+30 more)

### Community 67 - "test_source_reader.py"
Cohesion: 0.11
Nodes (24): SourceAccessError, _EveryFile, _find_repo(), _masked_repo(), _repo(), _search_repo(), _search_repo_matches(), test_absolute_path_refused() (+16 more)

### Community 68 - "_confirm"
Cohesion: 0.10
Nodes (44): _confirm(), Script, context(), transport(), revision(), test_a_corrected_observation_does_not_confirm_a_parameterised_query(), test_a_correction_and_partial_citations_cannot_hide_bad_evidence(), damage() (+36 more)

### Community 69 - "Security assessment (4)"
Cohesion: 0.08
Nodes (37): §6.2 Identity and Authentication Controls (Unsafe), §6.2.1 User Registration (Missing), §6.2.2 Password Reset (Missing), §6.2 API login credential verification (Unsafe), §6.8 Browser and Cross-Origin Controls (Weak), §6.8.1 Browser Security Headers and CORS/CSRF Posture (Weak), §6.9.3 Password Hashing and Credential Storage (Unsafe), CWE-1390 Weak Authentication (+29 more)

### Community 70 - "Container"
Cohesion: 0.06
Nodes (36): concurrency, cancel-in-progress, group, APPSEC_CONTAINER_IMAGE, name, runs-on, steps, timeout-minutes (+28 more)

### Community 71 - "Tests container image"
Cohesion: 0.09
Nodes (25): _instructions(), _not_in_lock(), _requirements(), _run_commands(), _secret_settings(), test_build_requirements_cover_the_build_system(), test_build_stops_without_readable_git_data(), test_checks_reject_unsafe_dockerfiles() (+17 more)

### Community 72 - "RunProgress"
Cohesion: 0.07
Nodes (7): category_name(), _minutes(), RunProgress, _spans(), columns(), test_the_status_line_stays_away_while_the_question_waits_and_the_new_limit_shows(), test_the_status_line_names_each_finding_under_test()

### Community 73 - "steps.py"
Cohesion: 0.10
Nodes (15): check_action(), inconclusive(), offered(), parse_step(), _shown(), step_schema(), _strict(), Unusable (+7 more)

### Community 74 - "Proof shape gaps 2026 11 10"
Cohesion: 0.12
Nodes (22): Boolean SQLi proof fails on a collection/search sink (Juice Shop product search, 2026-11-10), Empty versus nonempty result set cannot be pointed at with /data/0/...; balancing payload comments out OR description clause so true branch cannot reproduce uninjected baseline, injection_check requires 2xx answers, a declared JSON pointer value and baseline == positive == positive_other, plan_test friction: input_location query is not an enum value; hypothesis required but not visible in the error, Genuine boolean oracle on /rest/products/search rejected: both variants of T-004 ended inconclusive although the weakness is real, Repetition allowance counted identical cited requests and starved a corrected template (stagnation at step 10), Injection proof-form selection: confirm cheaply before exploiting (2026-11-21), The engine-error probe (VER-053) is the cheapest robust confirmer; an earlier run confirmed T-004 with q=apple quote pair (+14 more)

### Community 76 - "test_priority1_coverage.py"
Cohesion: 0.17
Nodes (14): setup(), test_agent_archive_result_keeps_requests_and_cleanup(), test_archive_escape_has_recorded_cleanup_and_code_checked_proof(), test_archive_probe_keeps_the_selected_variant_and_its_declared_field(), test_archive_probe_refuses_without_authority_before_any_request(), test_archive_scope_declaration_is_strict(), test_budget_stops_probe_and_never_repeats_an_unknown_upload(), test_existing_marker_location_prevents_upload() (+6 more)

### Community 77 - "test_annotated_report.py"
Cohesion: 0.09
Nodes (39): _annotated(), _between(), _copy(), _html(), _result(), test_a_block_is_shown_as_a_lowered_rating(), test_a_finding_none_of_whose_variants_was_tested_gets_no_section(), test_a_finding_without_a_unique_anchor_is_listed_at_the_end() (+31 more)

### Community 78 - "Anthropic model catalog"
Cohesion: 0.06
Nodes (34): cache_read_usd_per_million, cache_write_5m_usd_per_million, cache_write_usd_per_million, input_usd_per_million, output_usd_per_million, cache_read_usd_per_million, cache_write_5m_usd_per_million, cache_write_usd_per_million (+26 more)

### Community 79 - "Security assessment dvwa standard 0.1.0 (2)"
Cohesion: 0.11
Nodes (34): A1 Anonymous Internet Attacker, A2 Authenticated Internet Attacker, AC-B-001 User reads or changes data of another user or tenant (not rated, Inconclusive), AC-T-001 Account Takeover via XSS + Token Hijacking (Medium, Inconclusive), AC-T-002 Bulk Data Exfiltration via Broken Object Authorization (High, Fully viable), AC-T-004 Privilege Escalation via Mass-Assignment on Registration (Critical, Fully viable), AC-T-005 Authentication Bypass via Exposed Secret Material (High, Inconclusive), AC-T-006 Remote Code Execution via Server-Side Injection (High, Inconclusive) (+26 more)

### Community 80 - "evidence_review.py"
Cohesion: 0.08
Nodes (19): _attach(), _call(), _checks(), _clean(), _emit(), _images(), _not_sent(), _png() (+11 more)

### Community 81 - "test_access_without_credentials.py"
Cohesion: 0.04
Nodes (82): _offered_schema(), load_verifiable_cwes(), policy(), rule(), test_a_creation_or_anonymous_control_policy_cannot_prove_another_accounts_read(), test_a_finding_whose_requests_anyone_may_use_is_not_tested(), need(), test_a_normal_accounts_privileged_answer_breaks_only_admin() (+74 more)

### Community 82 - "Security assessment.annotated (2)"
Cohesion: 0.06
Nodes (34): meta, accepted_risks, analysis_duration_seconds, analysis_version, analyst, assessment_depth, asset_classification, business_context_sha256 (+26 more)

### Community 83 - "hosts.py"
Cohesion: 0.04
Nodes (43): AnthropicHost, catalog_prices(), _default_client(), _reason(), _breach(), ClaudeHost, _events(), CodexCliHost (+35 more)

### Community 84 - "Security assessment dvwa standard 0.1.0 (3)"
Cohesion: 0.11
Nodes (31): Finding class: Error Information Disclosure, Finding class: Insecure File Handling, Finding class: Open Redirect, Control category 6.10 File Parser and Outbound Request Controls (Weak), CWE-200, CWE-209, CWE-22, CWE-434 (+23 more)

### Community 85 - "AGENTS"
Cohesion: 0.10
Nodes (16): httpx==0.28.1 with httpcore and h11 (HTTP stack of GuardedHttpClient), Identities file: methods form, bearer, basic, session, oidc-authorization-code, oidc-device-code, oidc-password, oidc-client-credentials, command, none; holds env-var names not secrets, Login program (method command): run without shell outside scope and limits, shown before confirmation, prints bearer token or JSON session, Controller decides whether a step may run: finding or variant request, declared resource, evidenced route, derive_request, up to three harmless prerequisite GETs, Injection experiments: agent declares plan_test template, Verifier generates true/false controls and sends read controls at once; write controls only on send_controls, appsec_verifier/agent/derivation.py (module named in the docs), appsec_verifier/agent/experiments.py (module named in the docs), appsec_verifier/tools/http.py and httpx_transport.py (module named in the docs) (+8 more)

### Community 86 - "test_cost_followup.py"
Cohesion: 0.13
Nodes (16): _feedback(), _js_plan(), _negative_across(), _quoted(), _reviews_ctx(), _reviews_plan(), _reviews_target(), target() (+8 more)

### Community 87 - "Model catalog"
Cohesion: 0.09
Nodes (30): aliases, gpt-astra, gpt-luna, gpt-sol, cache_read_usd_per_million, cache_write_12h_usd_per_million, cache_write_30m_usd_per_million, input_usd_per_million (+22 more)

### Community 88 - "Security assessment dvwa standard 0.1.0 (4)"
Cohesion: 0.06
Nodes (31): meta, accepted_risks, analysis_duration_seconds, analysis_version, analyst, assessment_depth, asset_classification, business_context_sha256 (+23 more)

### Community 89 - "Security assessment (5)"
Cohesion: 0.04
Nodes (46): completed_at, yaml_sha256, branch, commit_sha, meta, accepted_risks, analysis_duration_seconds, analysis_version (+38 more)

### Community 90 - "Paste"
Cohesion: 0.11
Nodes (16): _ansi_c_quotes(), ask_hidden(), ask_hidden_block(), _decode_ansi_c(), PasteError, _read_block(), session_from_curl(), _ask_secret() (+8 more)

### Community 91 - "intrusive"
Cohesion: 0.09
Nodes (31): T-001, T-004, T-033, T-034, T-058, T-060, T-069, T-001 (+23 more)

### Community 92 - "test_engine_error_confirms_nosql_injection"
Cohesion: 0.40
Nodes (3): _nosql_target(), target(), test_engine_error_confirms_nosql_injection()

### Community 93 - "Security assessment (6)"
Cohesion: 0.06
Nodes (33): threats, changelog, abuse_case_fingerprints, analysis_version, assessment_depth, baseline_sha, carried_forward_components, changed (+25 more)

### Community 94 - "Security assessment dvwa standard 0.1.0 (5)"
Cohesion: 0.24
Nodes (28): Asset: Database account credentials (sensitivity High, assumed), Asset: User login credentials (sensitivity High, assumed), C-03 DVWA REST API (mostly in vulnerabilities/), Finding class: Cross-Site Scripting (XSS), Control category 6.7 Output Encoding and Rendering Controls (Weak), Control 6.7.1 Output Encoding and Client-Side Rendering (Weak), CWE-79, F-001 Reflected XSS from Unescaped Output (High) (+20 more)

### Community 95 - "Security assessment dvwa standard 0.1.0 (6)"
Cohesion: 0.07
Nodes (29): threats, changelog, abuse_case_fingerprints, analysis_version, assessment_depth, baseline_sha, carried_forward_components, changed (+21 more)

### Community 96 - "Container (2)"
Cohesion: 0.13
Nodes (17): container/build-requirements.txt: hashed build tools (packaging, setuptools, wheel) for the container wheel, packaging 26.3, setuptools 84.2.1, wheel 0.48.0 satisfy build-system.requires in pyproject.toml, container/requirements.txt: hashed runtime dependencies of the container image (base plus [agent], no proof browser), anthropic==0.125.0 (SDK for anthropic-api profile, kept below 1), jsonschema==4.26.0 with referencing, rpds-py, attrs (schema validation of YAML files), pydantic==2.14.3 and pydantic-core 2.50.4, pyyaml==6.0.3 (assessment, scope and identities YAML), requirements.lock: source of the pinned versions and hashes (raise a version there first) (+9 more)

### Community 97 - "test_container_smoke.py"
Cohesion: 0.21
Nodes (11): _host_user(), inputs(), _model_check(), _preflight(), _run(), test_claude_cli_starts(), test_export_writes_to_the_output_volume(), test_preflight_accepts_credentials_from_the_environment() (+3 more)

### Community 98 - "source_registrations"
Cohesion: 0.13
Nodes (11): _enclosing(), _evidence_line(), _imports_finding_file(), _named_handlers(), _py_module(), _py_names(), _registered(), registration_routes() (+3 more)

### Community 99 - "httpx_transport.py"
Cohesion: 0.06
Nodes (26): AddressCheckingBackend, _host_pattern(), checked(), _install_backend(), _NoCookies, _proxy_url(), transport_from_scope(), Backend (+18 more)

### Community 100 - "Security assessment (7)"
Cohesion: 0.22
Nodes (28): AC-T-001: Account Takeover via XSS + Token Hijacking, Asset: Database account credentials, Asset: User login credentials, §6.7 Output Encoding and Rendering Controls (Weak), §6.7.1 Output Encoding and Client-Side Rendering (Weak), CWE-79 Cross-site Scripting, F-001: Reflected XSS from Unescaped Output (High), F-019: Stored XSS (High) (+20 more)

### Community 101 - "Scope"
Cohesion: 0.07
Nodes (27): allow_state_change, auth_hosts, base_url, callback, base_url, host, port, environment (+19 more)

### Community 102 - "Tests name test"
Cohesion: 0.16
Nodes (21): _holding_steps(), _claim(), step(), _code_ctx(), _evaluator(), target(), _kept_as_data(), target() (+13 more)

### Community 103 - "test_scope_guard.py"
Cohesion: 0.05
Nodes (35): _ambiguous_path(), _auth_entry(), Decision, _dissect(), _ip(), _parse_iso(), parse_network(), _safe_dissect() (+27 more)

### Community 104 - "test_review_images.py"
Cohesion: 0.18
Nodes (20): post(), _copilot(), _openai_response(), ImageHost, png(), _review(), shot(), test_a_host_without_images_never_gets_them_and_a_refusing_host_gets_text_only_afterwards() (+12 more)

### Community 105 - "Tests login program"
Cohesion: 0.11
Nodes (20): _checked(), _expiry(), obtain(), parse_output(), program_env(), _auth(), _parse(), Runs (+12 more)

### Community 106 - "test_actionlog.py"
Cohesion: 0.09
Nodes (12): check_destination(), _destination(), open_log(), write_output(), ConsoleLog, _Tee, ActionLog, _lines() (+4 more)

### Community 107 - "_inj_ctx"
Cohesion: 0.05
Nodes (34): _always_failing_target(), target(), _double_quoted_target(), target(), _echo_target(), target(), _error_plan(), _generic_500_target() (+26 more)

### Community 108 - "Security assessment (8)"
Cohesion: 0.13
Nodes (26): A1 Anonymous Internet Attacker, A2 Authenticated Internet Attacker, AC-B-001: User reads or changes data of another user or tenant, AC-T-002: Bulk Data Exfiltration via Broken Object Authorization, AC-T-004: Privilege Escalation via Mass-Assignment on Registration, AppSec Analyzer v0.1.0a0, Browser Runtime, §6.4 Authorization Controls (Weak) (+18 more)

### Community 109 - "Security assessment.annotated (3)"
Cohesion: 0.12
Nodes (26): Supply-Chain / Build Attacker, AppSec Analyzer v0.1.0a0 (analysis v6), AppSec Verifier 0.1.0a1 (41af96b1, 2026-11-12), C-02 Sequelize application data access, C-03 CI/CD Pipeline, C-04 Web3 / Wallet / NFT Surface, C-05 Angular Frontend, C-06 MarsDB Embedded Store (+18 more)

### Community 110 - "Genericity review handoff 2026 11 12"
Cohesion: 0.12
Nodes (24): Genericity review handoff 2026-11-12: were the rules tuned to Juice Shop?, Access control in safe mode with two normal accounts and no test resource had no proof (largest class CWE-639, 862, 863), Commit 42dc88d: requests and proofs beyond Express and JSON (VER-008, 053, 055, 056), Commit 9f6d2fa: CWE-285 joins access control, CWE-23 and 73 join path traversal, CWE drift in the Analyzer: one weakness gets different CWEs in different runs; CWE-285, 23, 73 take their class proof, CWE positive list limits testing: unsupported DVWA 41 of 73, Spring 26 of 43, Juice Shop 59 of 110, mostly static weaknesses, Injection observation read only a JSON pointer; VER-055 adds text and whole-number observation in page answers; more engine-error tokens, Open items: indicative path for unsupported CWEs, mass assignment CWE-915, safe-mode access control, command template separators, XML bodies, separate routing files (+16 more)

### Community 111 - "Security assessment.annotated (4)"
Cohesion: 0.17
Nodes (25): AC-B-007 User misuses a privileged function for another purpose (Fully viable), Asset: Shop relational data, 6.4 Authorization Controls [Weak], Dynamic verification section (§ before Management Summary), F-010 Insecure Direct Object Reference (payment.ts) [Critical], F-010 contradicted by verification: control evidenced at payment.ts:41 and :70, F-039 Unauthenticated key and log file exposure (keyServer.ts:14) [High], F-058 Encryption keys and logs served without authorization (server.ts:278) [High] (+17 more)

### Community 112 - "Security assessment.annotated (5)"
Cohesion: 0.15
Nodes (25): AC-T-007 Privileged Action via Prompt Injection into a Tool-Calling Model (Fully viable), Internet Attacker (can self-register), Juice Shop User (victim role), C-01 Juice Shop Express Server, Configured chatbot LLM provider, Requester-chosen image URL host, Configured solutions webhook, F-038 Chatbot accepts client-supplied message roles and history [High] (+17 more)

### Community 113 - "test_progress.py"
Cohesion: 0.08
Nodes (20): _experiment(), _redact_all(), _shown(), slow_ticker(), _started(), test_a_block_cut_short_by_a_limit_shows_its_held_controls_before_the_stop(), test_a_checked_negative_verdict_says_its_proof_was_checked_in_grey(), test_a_control_shows_no_credential_value() (+12 more)

### Community 114 - "Run 144 access control proof gap 2026 11 22"
Cohesion: 0.18
Nodes (17): Task 8: sessions some applications read from a cookie while the Verifier sends the token as a header (Juice /rest/user/whoami), Run 144 analysis (2026-11-22): why no access-control finding was confirmed, Breadth: object-level reads of an existing record affect one to three findings per assessment across five assessments, Correction on merged changes: da71da9 role fix worked; T-035 confirmed by engine-error probe not by 834eae6 $in/$nin; VER-066 name test never reached, Ranked next steps: time/throughput, tell agent when no preparation route exists, owner-anchor read proof, preparation from source, console message fix, cookie auth and name-test routing, Result: 6 confirmed (injection/XSS), 5 inconclusive, 32 not tested; 29m57s, 107 calls, USD 12.76; time limit hit at finding 10 of 30, Run 144: Juice Shop intrusive claude (Sonnet 5.5) run, 32 findings high and above, limits 30 min, USD 30, 500 calls, T-002 basket variants: no creation route exists; no proof form compares two accounts reads of an existing record (+9 more)

### Community 115 - "verification.yaml"
Cohesion: 0.12
Nodes (29): Juice Shop run console output (SVG image, plain text with colour codes, HTML), Appendix: test plan, test agent explanation, technical QA and evidence review per finding, status, Rating change after verification: T-001 High to Critical, Remaining variants not tested after a confirmed variant, Summary and overview table of selected findings, T-001 Angular sanitizer bypass XSS (confirmed, 3 variants, High to Critical), T-058 Encryption keys and logs served without authorization (confirmed) (+21 more)

### Community 116 - "test_url_scope.py"
Cohesion: 0.13
Nodes (21): target(), fits(), read_report(), _ok(), _scope_file(), Target, test_a_scope_file_that_does_not_forbid_writes_leaves_them_to_allow_intrusive(), test_a_scope_file_that_forbids_writes_blocks_an_intrusive_run_before_any_contact() (+13 more)

### Community 117 - "Write prompt"
Cohesion: 0.11
Nodes (6): CeilingPrompt, read_answer(), text(), _now(), WritePrompt, test_keys_typed_before_the_question_are_discarded_and_the_run_time_ends_the_wait()

### Community 118 - "Security assessment dvwa standard 0.1.0 (7)"
Cohesion: 0.15
Nodes (21): C-01 MariaDB database, C-04 DVWA Web Application, Finding class: Unauthenticated Management Plane, Control 6.11.1 Database network isolation and persistence (Partial), Control category 6.2 Identity and Authentication Controls (Unsafe), Control 6.2 API login credential verification (Unsafe), CWE-306, CWE-307 (+13 more)

### Community 119 - "Tests budget prompt"
Cohesion: 0.15
Nodes (14): _budget(), FakeProgress, _prompt(), test_a_cost_that_cannot_be_bounded_is_never_a_question(), test_a_higher_ceiling_the_operator_typed_lets_the_run_go_on(), test_a_run_asks_at_most_max_raises_times(), test_a_run_that_reaches_its_ceiling_goes_on_after_a_raise(), test_a_run_whose_ceiling_is_kept_stops_with_the_limit_exit() (+6 more)

### Community 120 - "parametrize"
Cohesion: 0.13
Nodes (10): screenshot_option(), observed_values(), test_a_page_observation_marks_only_values_it_read(), test_browser_check_refusals_become_tool_errors(), test_browser_check_refuses_an_unrenderable_recorded_step(), test_evidence_files_are_named_after_the_finding_and_its_title(), test_screenshot_crop_is_bounded_even_if_the_page_alters_the_result(), test_screenshot_option_accepts_known_classes() (+2 more)

### Community 121 - "Evidence verification handoff 2026 11 08"
Cohesion: 0.12
Nodes (19): appsec_verifier/tools/browser.py (module named in the docs), Proof browser: headless Chrome via Playwright in a loopback-only network namespace; every page request intercepted; alert/confirm/prompt replaced by reporting function, Worked example: reflected XSS finding T-036 confirmed in three steps (probe, browser_check with marker payload, submit_verdict), XSS proof check: browser_check on the finding route with executed marker, request did not carry joined marker; negative XSS needs a loaded 2xx page carrying both marker parts, Handoff 2026-11-08 (German): improving evidence checks, reliability of proofs before more test capability, Implementation update: structured planning, fresh controls for SQL/NoSQL/LDAP and arithmetic, literal-input contract, timing never confirms, declared sessions and resources, Gap 1: a safe parameterized search (apple/APPLE vs banana) was confirmed as injection by injection_check, Gap 6: no live-model evaluation of test selection; offline test hands the planner the filter bypass (+11 more)

### Community 122 - "fixed"
Cohesion: 0.16
Nodes (14): T-001, T-002, T-003, hoped_for, must_not_be, hoped_for, must_not_be, must_not_be (+6 more)

### Community 123 - "Security assessment dvwa standard 0.1.0 (8)"
Cohesion: 0.11
Nodes (22): AC-B-006 User keeps using a withdrawn right (Medium, Inconclusive), Finding class: Broken Authentication, Control 6.10.1 reCAPTCHA verification outbound call (Partial), Control category 6.3 Session and Token Controls (Weak), Control 6.3.1 Anti-CSRF token on login form (Partial), CWE-288, CWE-384, CWE-613 (+14 more)

### Community 124 - "Guard hardening handoff 2026 11 07"
Cohesion: 0.12
Nodes (21): Target on same machine: --network host so localhost reaches the target and the SSRF listener can be reached; otherwise SSRF stays inconclusive, Gap 5: SSRF callback hits not correlated per attempt; management endpoints and XXE need their own bounded proofs, Handoff 2026-11-07 (German): hardening of the Verifier, third session, Callback listener binds loopback only; remote targets need a TLS tunnel named in callback.base_url, Decisions: limits must be > 0 except rate 0, http_request follows no redirects, callback only loopback, marker file 16-128 chars, timing proof, dependencies never raised automatically, Lockfiles with hashes and anthropic<1 rule (0a18e08) and venv recipe for pinned test runs, Open points: internal host names without networks, anthropic-api refusal as refused, anthropic 1.x migration to httpx2, Open: VER-012 text says operator-controlled benign URL but code observes a redirect to <marker>.invalid (+13 more)

### Community 125 - "with"
Cohesion: 0.18
Nodes (15): steps, steps, steps, id, if, name, run, uses (+7 more)

### Community 126 - "Tests preflight"
Cohesion: 0.10
Nodes (15): _cause(), _chain(), confirm_authorization(), _names(), test_ci_flag_confirms_without_prompt(), test_default_yes_does_not_confirm_a_non_interactive_run(), must_not_run(), test_enter_confirms_only_with_default_yes_and_the_prompt_says_so() (+7 more)

### Community 127 - "How verification works"
Cohesion: 0.09
Nodes (27): docs/how-verification-works.md: how a verdict comes about, with one XSS finding walked through, Before the first request: CWE positive list, test plan, one confirmation, pre-flight (one GET, one login per identity, one fixed model prompt), Where it lives in the code: stage to file table (cli, loader, preflight, runner, agent loop, controller, proof, browser, limits, report), When a call goes wrong: invalid step is inconclusive, schema-breaking arguments refused, retry once on passing failure, three failed calls stop model calls, tool use by claude/codex-cli is a confinement breach, appsec_verifier/tools/callback.py (module named in the docs), appsec_verifier/agent/controller.py (module named in the docs), appsec_verifier/agent/hosts.py and host_*.py (module named in the docs), appsec_verifier/limits.py and data/limits.yaml (module named in the docs) (+19 more)

### Community 128 - "Console.log"
Cohesion: 0.10
Nodes (27): Choosing findings: --category (incl. quick), --severity, --min-severity, --only; quick findings first, then most severe first, Output directory and --resume: private per-run directory, --overwrite, resume keeps checked verdicts, earlier-confirmation hints, --no-earlier-hints, Analysis brief: unverified findings, juice-shop-std3 run 143 (2026-11-21), Group A never reached (time limit): candidate measures order cheapest-first, parallel read-only findings in intrusive run, surface the binding limit, retune default caps, Group C: T-023 and T-024 need a marker_file in a scope file; data gap not a bug, Run 143: intrusive strict-severity run, 5 confirmed, 5 inconclusive, 33 not tested; ended at 29m55s of 1800 s at finding 10 of 30; USD 10.92 of 30, R2 (VER-050): source content search for a literal string, with path and line, same confinement as read_source, R4 (VER-026): within one severity, read-reachable findings first, then writes, then findings without a named request (+19 more)

### Community 129 - "Security assessment (9)"
Cohesion: 0.19
Nodes (21): C-01 MariaDB database, C-04 DVWA Web Application, §6.10.1 reCAPTCHA verification outbound call (Partial), §6.5 Query Construction and Data Access Controls (Weak), §6.5.1 Login SQL query construction (Weak), CWE-530 Exposure of Backup File, CWE-89 SQL Injection, F-002: SQL injection (High) (+13 more)

### Community 130 - "Security assessment.annotated (6)"
Cohesion: 0.10
Nodes (21): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model, reasoning_effort (+13 more)

### Community 132 - "Scope (2)"
Cohesion: 0.10
Nodes (20): allow_state_change, base_url, deny_paths, environment, expected_build, commit, version, hosts (+12 more)

### Community 133 - "_build_planner_factory"
Cohesion: 0.12
Nodes (14): _build_planner_factory(), ProfileError, _args(), _codex_resolve(), FakeRun, test_claude_bills_the_api_with_a_key_or_when_its_login_says_so(), test_claude_resolve_uses_login_or_key(), test_codex_resolve_disables_every_feature_and_needs_chatgpt_login() (+6 more)

### Community 134 - "Verification simplification plan 2026 11 10"
Cohesion: 0.14
Nodes (18): Evidence presentation review: after a confirmed finding checks that report text and screenshots show the proof; never changes a verdict, appsec_verifier/verify/evidence_review.py (module named in the docs), appsec_verifier/agent/technical_review.py (module named in the docs), proof_ready signal: when recorded steps already meet the class proof the tool result names them and the next step is submit_verdict, Technical QA: independent reviewer of negative or unproven results in separate calls; can only ask questions, never confirm, Analyzer verification_context v1 (REQ-049): variants, request, query/sink construction, processing order, controls, unknowns, shared schema in both repositories, Simpler, cheaper verification: implementation plan (2026-11-10), D3: a variant whose request another variant already tested is not tested again (+10 more)

### Community 135 - "Findings: why results stay inconclusive, and where to go next (2026-12-10)"
Cohesion: 0.17
Nodes (11): Causes of the remaining inconclusive results, Findings: why results stay inconclusive, and where to go next (2026-12-10), Goal and guardrails, How to measure a run, Intrusive run of 2026-12-10 (evening), Next steps from this run, Next steps, in this order, Observations (+3 more)

### Community 136 - "Loader"
Cohesion: 0.17
Nodes (9): classify(), _first_location(), _plain_name(), _rule(), _anchor_file(), cwe_family(), match_key(), norm_file() (+1 more)

### Community 138 - "same_origin"
Cohesion: 0.05
Nodes (25): BrowserSignIn, work(), work(), _close(), _failure(), _launch(), _pump(), _start() (+17 more)

### Community 139 - "_ctx"
Cohesion: 0.15
Nodes (16): _ctx(), FakeBrowser, _recorded_ctx(), Scripted, test_a_prior_unrelated_step_with_the_joined_marker_does_not_poison_later_proof(), test_an_executed_marker_joined_at_runtime_confirms(), test_an_executed_marker_whose_proof_url_already_carried_it_does_not_confirm(), test_browser_check_attaches_identity_only_to_its_declared_origin() (+8 more)

### Community 140 - "Tests rating"
Cohesion: 0.23
Nodes (12): _level(), rate(), test_a_block_lowers_likelihood_and_severity_one_level_each(), test_a_block_never_goes_below_informational(), test_a_threat_the_rules_cannot_read_is_not_rated(), test_confirmed_changes_nothing_when_the_exploit_was_already_assumed(), test_confirmed_never_goes_above_critical(), test_confirmed_raises_a_likelihood_below_high_and_the_severity_one_level() (+4 more)

### Community 141 - "Transport"
Cohesion: 0.14
Nodes (23): Abort, answer(), Fulfil, _init_script(), _wrapper_script(), _answer(), _doc(), _http() (+15 more)

### Community 142 - "Tests screenshot credentials"
Cohesion: 0.16
Nodes (12): capture(), framed(), redact(), save(), test_captions_are_masked_before_rendering_and_marked_in_evidence(), test_failed_framing_does_not_save_an_unlabelled_fallback(), test_live_application_observation_checks_before_writing(), test_masking_failures_never_allow_capture() (+4 more)

### Community 143 - "Access control proofs handover 2026 11 22"
Cohesion: 0.16
Nodes (15): Limits table: cost 10, calls 500, requests 2000, attempts 12, duration 1800 s, rate 5/s, parallel 4 (2 for codex-cli/copilot-cli); limits are run-wide, Model and costs: --profile, --model, --cost-limit (default USD 10, asks for higher in a terminal), per-finding quarter share, Limits that hold throughout: steps 12, spend 10 USD, per-finding 25 percent, calls 500, requests 2000, run time 1800 s, rate 5/s, Handover 2026-11-22: access-control proofs, a step reserve and per-call cost shares, Open analysis tasks: orientation cost, QA source reads, prerequisite reads as proof, routes outside evidence, cookie sessions, unanchored records, comparison image wording, per-finding cost share, Per-call cost shares apply only while another worker can still test a finding (RunBudget.add_testers), Commits done on main: VER-067 existing-record proof, derive_request hints, a3c8229 proof_feedback needs, c441a36 report colours, Juice Shop std3 runs 146-162: T-010, T-002, T-042 outcomes (inconclusive, blocked-by-control, model refusals) (+7 more)

### Community 144 - "Tests identities preflight"
Cohesion: 0.13
Nodes (17): _check_identities(), _load_yaml(), _read_scope(), _validate_scope(), check(), test_scope_resources_do_not_authorize_other_hosts_or_roles(), _file(), test_a_run_without_a_terminal_asks_nothing() (+9 more)

### Community 145 - "Conftest"
Cohesion: 0.17
Nodes (7): _no_implicit_live_browser(), initialize(), refused(), _plain_console(), _probe_already_ran(), probe_gate(), _temporary_data_directory()

### Community 146 - "VER-030: Safe mode is the default"
Cohesion: 0.23
Nodes (19): Run header: safe read-only mode, no scope file, ci-flag authorisation, build unknown, T-039 Unauthenticated key and log file exposure (inconclusive), Run budget and limits (requests, rate, time, cost), VER-001: Require an explicit authorisation scope, VER-008: Verify the finding and its necessary preparation, VER-009: Require real execution as proof of XSS, VER-014: Use safe, marked, reversible probes, VER-015: Bound every run (+11 more)

### Community 147 - "test_verification_flow.py"
Cohesion: 0.26
Nodes (9): _experiment_state(), accepted(), test_agent_controls_cannot_be_confused_with_generated_write_controls(), test_executed_controls_use_recorded_proof_feedback_without_resending(), test_get_xss_has_no_false_post_limitation(), test_plan_and_agent_explain_unavailable_paths_without_disallowing_alternatives(), test_revised_plan_does_not_inherit_old_execution_or_proof(), test_spent_finding_budget_refuses_followup_execution() (+1 more)

### Community 148 - "Security assessment dvwa standard 0.1.0 (9)"
Cohesion: 0.22
Nodes (16): Finding class: Injection, Control category 6.5 Query Construction and Data Access Controls (Weak), Control 6.5.1 Login SQL query construction (Weak), CWE-78, CWE-89, F-002 SQL injection (High), F-007 OS command injection in shell commands built from request input (Critical), F-022 SQL injection (High) (+8 more)

### Community 149 - "Security assessment.annotated (7)"
Cohesion: 0.21
Nodes (18): Abuse Cases (§9, verified attack chains), AC-B-001 User reads or changes data of another user or tenant (Fully viable), AC-B-002 User gains more rights than intended (Fully viable), AC-B-005 User exceeds a limit or a one-time entitlement (Fully viable), AC-T-002 Bulk Data Exfiltration via Broken Object Authorization (Partially blocked), AC-T-004 Privilege Escalation via Mass-Assignment on Registration (Fully viable), F-002 Systemic missing object ownership checks across address, basket, coupon [High], F-036 Wallet top-up accepts unvalidated attacker-chosen balance [High] (+10 more)

### Community 150 - "execution_deadline"
Cohesion: 0.11
Nodes (13): deadline_left(), _DeadlineExpired, execution_deadline(), expired(), worker_thread(), test_deadline_and_error_cleanup_kill_the_cli_group(), test_deadline_interrupts_operation_and_restores_signal(), test_nested_deadline_preserves_window_reason() (+5 more)

### Community 151 - "test_inconclusive_causes.py"
Cohesion: 0.30
Nodes (8): _by_finding(), _record(), _result(), _run(), test_a_stopped_run_without_a_report_is_read_from_the_action_log_alone(), test_controls_the_verifier_sends_are_not_counted_as_decisions(), test_each_undecided_variant_gets_one_cause_and_variants_of_a_finding_stay_apart(), test_the_summary_names_each_cause_once()

### Community 152 - "Security assessment.annotated (8)"
Cohesion: 0.23
Nodes (17): AC-T-003 Privilege Escalation to Admin via JWT Algorithm Confusion (Fully viable), AC-T-005 Authentication Bypass via Exposed Secret Material (Fully viable), Asset: JWT session tokens, C-09 Authentication & Session Surface, 6.9 Cryptography Secrets and Data Protection [Weak], F-003 JWT stored in script-readable storage [High], F-048 Hardcoded JWT signing key and HMAC secrets [High], F-071 Chatbot trusts unverified JWT payload for identity [Medium] (+9 more)

### Community 153 - "Security assessment.annotated (9)"
Cohesion: 0.24
Nodes (17): Asset: User credentials (MD5 hashes), Attack Walkthroughs (§3, sequence diagrams per Critical), Critical Findings by Root Cause (mermaid tree), 6.5 Query Construction and Data Access Controls [Unsafe], F-004 SQL injection in product search (routes/search.ts:23) [Critical], F-011 SQL injection in login credential query (routes/login.ts:34) [Critical], F-012 Code injection in user profile (routes/userProfile.ts:61) [Critical], F-025 Request body orderLinesData evaluated by notevil in vm (b2bOrder.ts:23) [High] (+9 more)

### Community 154 - "Recorder"
Cohesion: 0.08
Nodes (13): Probe, Recorder, test_a_confirmed_findings_other_variants_are_not_tested(), test_a_finding_an_earlier_run_wide_limit_stopped_is_shown_without_an_agent(), run(), test_a_finding_that_depends_on_a_confirmed_one_is_still_tested(), test_an_unconfirmed_findings_variants_are_all_tested(), test_the_runner_gives_the_rating_after_the_last_variant_of_a_finding_from_all_its_variants() (+5 more)

### Community 155 - "Security assessment.annotated (10)"
Cohesion: 0.14
Nodes (16): evidence, steps, file, line, open_registration_resolution, disputed, evidence, open (+8 more)

### Community 156 - "VER-016: Handle test credentials as secrets"
Cohesion: 0.24
Nodes (20): AI Secure Coding Baseline (aiscb), Authorisation scope (scope file or target URL), Model profile (agent CLI or API), Test identities (named role labels), VER-002: Confirm before the first request, VER-003: Verify the target before testing, VER-004: Keep the operator in control of the target boundary, VER-005: Consume the assessment as untrusted input (+12 more)

### Community 157 - "BrowserUnavailable"
Cohesion: 0.12
Nodes (17): _proof_browser(), _screenshot_classes(), BrowserError, BrowserUnavailable, ProofBrowser, _sel(), test_browser_is_prepared_only_for_xss_and_reports_when_unavailable(), missing() (+9 more)

### Community 158 - "test_result_times.py"
Cohesion: 0.18
Nodes (10): list_categories(), select(), verified_findings(), _p(), test_category_combines_with_min_severity(), test_category_matches_class(), test_category_matches_technique(), test_list_categories_includes_classes_and_techniques() (+2 more)

### Community 159 - "test_cost_followup.py"
Cohesion: 0.09
Nodes (23): _contract_case(), _experiments(), _page_ctx(), _page_plan(), _search_ctx(), _search_plan(), test_a_failed_control_is_named_in_the_experiment_feedback(), test_a_false_condition_answered_with_404_is_not_said_to_miss_the_handler() (+15 more)

### Community 160 - "Security assessment (10)"
Cohesion: 0.11
Nodes (23): evidence, scheme, scope, transport, evidence, evidence, data_flows, authentication (+15 more)

### Community 161 - "Security assessment dvwa standard 0.1.0 (10)"
Cohesion: 0.13
Nodes (15): scheme, scope, transport, data_flows, authentication, data_classification, diagram_label, direction (+7 more)

### Community 162 - "VER-010: Prove access-control findings by comparison"
Cohesion: 0.26
Nodes (18): Not tested findings (49) with reasons, Proof of concept excerpts with marked decisive parts and HAR evidence files, Headless proof browser, Proof of concept record per tested finding, VER-006: Select only verifiable finding classes, VER-010: Prove access-control findings by comparison, VER-022: Keep evidence reviewable, redacted and private, VER-034: Record a proof of concept for every tested finding (+10 more)

### Community 163 - "Security assessment (11)"
Cohesion: 0.14
Nodes (13): abuse_case_analysis, catalog_evaluated, reason, status, id, reason, source, title (+5 more)

### Community 164 - "Security assessment (12)"
Cohesion: 0.10
Nodes (21): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+13 more)

### Community 165 - "Security assessment (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 166 - "Security assessment dvwa standard 0.1.0 (11)"
Cohesion: 0.14
Nodes (13): abuse_case_analysis, catalog_evaluated, reason, status, id, reason, source, title (+5 more)

### Community 167 - "Security assessment dvwa standard 0.1.0 (12)"
Cohesion: 0.14
Nodes (14): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+6 more)

### Community 168 - "Security assessment dvwa standard 0.1.0 (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 169 - "Security assessment.annotated (11)"
Cohesion: 0.14
Nodes (14): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+6 more)

### Community 170 - "Security assessment.annotated (12)"
Cohesion: 0.16
Nodes (13): AC-B-003 User takes over another account (Fully viable), 6.7 Output Encoding and Rendering Controls [Weak], F-001 Angular sanitizer bypass causes XSS in about, search, administration [High], F-022 Password reset relies on guessable security answer [High], M-028 Encode output instead of bypassing the framework sanitizer [P2], M-042 Strengthen recovery with emailed one-time token [P2], TC-AI-01 Untrusted content cannot steer the model into privileged actions, TC-AI-03 Model-selected tools, objects, and destinations are authorized and restricted (+5 more)

### Community 171 - "Security assessment.annotated (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 172 - "AGENTS.md: maintainer and coding-agent instructions"
Cohesion: 0.13
Nodes (11): AGENTS.md: maintainer and coding-agent instructions, Commits: subject "area: summary", body says what and why; never commit .env, run output or credentials, Conventions: from __future__ annotations, ruff E,F,I,UP,B at 120, module docstrings name VER-IDs, lazy optional imports, Layout table of appsec_verifier modules (cli, loader, scope/guard, limits, agent/, verify/, auth/, tools/), Tests run offline using fakes (FakeTransport, FakeClient, FakeRun, httpx.MockTransport), AppSec Verifier: active security test tool whose safety controls are part of the product, Setup and checks: hash-pinned installs, pytest, ruff; never verify against a real target to check a change, requirements.md: VER-ID requirement entries the specification cites (+3 more)

### Community 173 - "browser.py"
Cohesion: 0.06
Nodes (29): cookie_observations(), _accepted(), _capture(), Captured, _check_url(), _credential_query(), _header(), unavailable() (+21 more)

### Community 174 - "model_configuration"
Cohesion: 0.05
Nodes (37): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model, reasoning_effort (+29 more)

### Community 175 - "Security assessment dvwa standard 0.1.0 (14)"
Cohesion: 0.15
Nodes (13): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model_configuration, control_analyst (+5 more)

### Community 176 - "appsec_verifier/__init__.py"
Cohesion: 0.17
Nodes (16): _pipx_source(), _metadata(), _setup(), run(), test_an_upgrade_that_cannot_run_or_times_out_exits_with_an_error(), test_anything_but_yes_or_enter_installs_nothing(), test_end_of_input_installs_nothing(), test_failed_upgrade_shows_the_pipx_output_and_exits_with_an_error() (+8 more)

### Community 177 - "Handover: fewer inconclusive results (2026-12-09)"
Cohesion: 0.18
Nodes (9): signed_in_check(), Full run of 2026-12-10, Goal and guardrails, Handover: fewer inconclusive results (2026-12-09), Next steps, Operator's targeted run, Queued after the full run of 2026-12-10, Results so far (Juice Shop, safe mode, Sonnet 5.5) (+1 more)

### Community 178 - "Security assessment.annotated (14)"
Cohesion: 0.17
Nodes (11): abuse_case_analysis, reason, status, business_context_trace, applied_finding_count, component_coverage, fields_present, sha256 (+3 more)

### Community 179 - "results"
Cohesion: 0.17
Nodes (12): results, class, confidence, deviation, identities_used, limits_hit, observations, rationale (+4 more)

### Community 180 - "to_html"
Cohesion: 0.14
Nodes (9): _cover(), _heading_ids(), add(), _navigation(), _text(), to_html(), test_screenshots_are_embedded_and_linked(), test_text_from_the_target_and_the_model_never_becomes_markup() (+1 more)

### Community 181 - "Limits"
Cohesion: 0.18
Nodes (10): limits, cost_limit_usd, finding_cost_fraction, max_attempts, max_calls, max_duration_s, max_requests, min_finding_cost_usd (+2 more)

### Community 182 - "Security assessment (15)"
Cohesion: 0.24
Nodes (11): AC-B-006: User keeps using a withdrawn right, §6.3 Session and Token Controls (Weak), §6.3.1 Anti-CSRF token on login form (Partial), CWE-384 Session Fixation, CWE-613 Insufficient Session Expiration, F-016: Login keeps the pre-authentication session ID at lower (High), F-068: User keeps using a withdrawn right (Medium), M-008: Manual review: verify User keeps using a withdrawn right at Token.php:57 (P3, effort Medium) (+3 more)

### Community 183 - "Verification (4)"
Cohesion: 0.18
Nodes (11): shown, elapsed_ms, facts, request, request_excerpt, response, response_excerpt, role (+3 more)

### Community 184 - "Verification (5)"
Cohesion: 0.18
Nodes (11): checked, contract, form, hypothesis, kind, observation_pointer, scope, steps (+3 more)

### Community 185 - "Verifiable cwes"
Cohesion: 0.20
Nodes (9): verifiable_cwes, class, cwe, may_require_state_change, name, notes, proof_method, technique (+1 more)

### Community 186 - "SourceReader"
Cohesion: 0.10
Nodes (11): _holds_secrets(), SourceReader, done(), test_source_read_cap_applies_before_decoding(), test_a_source_path_the_file_system_cannot_use_is_a_tool_error(), test_an_unreadable_source_file_is_a_tool_error(), test_model_source_masks_common_camel_case_fields_and_numeric_json(), test_model_source_masks_credentials_before_selecting_lines_and_cutting() (+3 more)

### Community 187 - "Security assessment dvwa standard 0.1.0 (15)"
Cohesion: 0.22
Nodes (10): Finding class: OAuth / OIDC Misconfiguration, CWE-1390, CWE-598, F-014 Static public token in URL accepted as authentication (High), F-029 Login passwords sent in GET query string (High), F-040 OAuth password grant accepted by API login (Medium), M-025 Replace static URL token with session-bound credentials, M-039 Submit credentials via POST body over TLS (+2 more)

### Community 188 - "Identities"
Cohesion: 0.20
Nodes (9): login_url, password_env, password_field, username_env, username_field, identities, auth, method (+1 more)

### Community 190 - "Verification (6)"
Cohesion: 0.22
Nodes (9): images_reviewed, issues, presentations, reason, reviews, rounds, variants, visual_review (+1 more)

### Community 191 - "Identities (2)"
Cohesion: 0.20
Nodes (9): client_id, issuer, scope, target_origin, token_env, identities, auth, method (+1 more)

### Community 192 - "Dependabot"
Cohesion: 0.20
Nodes (9): dependency-name, update-types, interval, updates, directory, ignore, package-ecosystem, schedule (+1 more)

### Community 193 - "Tests guided (2)"
Cohesion: 0.20
Nodes (8): test_a_found_scope_file_that_cannot_be_used_blocks_and_is_not_replaced(), test_an_existing_report_is_not_asked_about_with_overwrite_or_resume(), test_an_unavailable_profile_blocks_before_any_question_and_names_the_option(), factory(), test_cancelling_at_any_question_contacts_nothing(), test_main_asks_nothing_without_a_terminal_or_with_the_flag(), test_non_interactive_runs_verify_with_the_options(), test_without_high_findings_the_next_lower_severity_is_offered()

### Community 194 - "test_search_masks_only_the_files_that_hold_the_string"
Cohesion: 0.40
Nodes (3): masked(), test_search_masks_only_the_files_that_hold_the_string(), count()

### Community 195 - "Security assessment (16)"
Cohesion: 0.22
Nodes (9): CWE-288 Authentication Bypass Using an Alternate Path, CWE-348 Use of Less Trusted Source, CWE-807 Reliance on Untrusted Inputs in a Security Decision, F-008: CAPTCHA bypass by posting step 2 directly (High), F-013: Client-controlled CAPTCHA completion flag (High), F-051: Spoofable client IP in access audit log (Medium), M-019: Verify CAPTCHA (P2, effort Low), M-024: Use trusted client IPs for rate limiting (P2, effort Low) (+1 more)

### Community 196 - "Identities (3)"
Cohesion: 0.22
Nodes (8): check_url, command, headers, target_origin, identities, auth, method, role

### Community 197 - "Tests guided (3)"
Cohesion: 0.22
Nodes (4): env(), go(), Script, with_resource()

### Community 198 - "Security assessment (17)"
Cohesion: 0.25
Nodes (8): assets, classification, component_refs, description, id, name, component_id, relation

### Community 199 - "endpoints.py"
Cohesion: 0.16
Nodes (11): _entries(), _Entry, finding_brief(), add(), _fits(), _list(), _locations(), _route_ids() (+3 more)

### Community 200 - "Security assessment (19)"
Cohesion: 0.25
Nodes (8): business_context_trace, applied_finding_count, component_coverage, fields_present, sha256, source, source_kind, status

### Community 201 - "Security assessment dvwa standard 0.1.0 (16)"
Cohesion: 0.25
Nodes (8): assets, classification, component_refs, description, id, name, component_id, relation

### Community 202 - "Security assessment dvwa standard 0.1.0 (17)"
Cohesion: 0.43
Nodes (8): evidence, evidence, evidence, evidence, file, line, evidence, evidence

### Community 203 - "Security assessment dvwa standard 0.1.0 (18)"
Cohesion: 0.25
Nodes (8): business_context_trace, applied_finding_count, component_coverage, fields_present, sha256, source, source_kind, status

### Community 204 - "Security assessment.annotated (15)"
Cohesion: 0.46
Nodes (8): Asset: Product reviews and orders (MarsDB), F-033 NoSQL injection in product reviews $where (showProductReviews.ts:36) [High], F-034 NoSQL injection in order tracking $where predicate (trackOrder.ts:18) [High], M-051 Replace $where string with structured query [P2], M-052 Query orders by exact orderId match [P2], TC-INPUT-02 NoSQL predicates are not built from input, Variant not attempted: safe mode, state change needed, W-006 Document-database queries take their structure from application values [High]

### Community 205 - "Security assessment.annotated (16)"
Cohesion: 0.25
Nodes (8): Appendix A: Attack Vector Taxonomy, Attack vector: Architectural (no runtime entry point), Attack vector: Build-Time, Attack vector: Internet Anon, Attack vector: Internet Priv User, Attack vector: Internet User, Attack vector: Repo-Read, Attack vector: Victim-Required

### Community 206 - "live"
Cohesion: 0.18
Nodes (11): default, description, cost_limit, live, poc, default, description, type (+3 more)

### Community 207 - "interactive.py"
Cohesion: 0.13
Nodes (9): authorization_code(), device_code(), _enter(), LoginUI, _loopback(), _open_url(), _plain(), _seconds() (+1 more)

### Community 208 - "Continuous control (VER-036): deadlines before each call, request must match assessed/declared/derived route, source route registrations, page-script file path rule (VER-056), prerequisite reads, repetition budget per accepted plan, stagnation stops"
Cohesion: 0.15
Nodes (14): Task 6: reads sent with prerequisite true were accepted as proof although VER-047 says a prerequisite read is never a proof, T-010 IDOR payment cards: fails at preparation; POST /api/Cards is registered in server.ts but derive_request refuses a search step and a non-evidence source, T-010: defensible negative recorded inconclusive; plan pinned the list route and a clean negative verdict needed the positive-proof ritual, Assessment handoff and bounded proof extensions (2026-11-09), Archive upload proof (VER-045): operator declares upload route, field, extraction directory and read mapping; generated ZIP with one ../marker entry; upload never retried, Existing state-change proof (VER-010) already implemented for operator-owned resources; no implicit workflow across variants, Path input proof (VER-044): one whole-segment placeholder bound, only that value encoded, guarded transport checks the URL; real in-memory SQLite tests, Route selection repaired under VER-005 and VER-008: explicit requests and resolved route references suppress unrelated source-location matches (+6 more)

### Community 209 - "Security assessment (20)"
Cohesion: 0.29
Nodes (7): abuse_cases, attack_surface, components, instances, mitigations, threats, added

### Community 210 - "_system"
Cohesion: 0.24
Nodes (8): _closing(), _common(), _marker_proof(), _marker_task(), _system(), test_prompts_name_the_traversal_and_ssrf_markers_but_never_the_file_content(), test_the_system_prompt_is_the_same_for_every_marker_and_the_task_names_the_marker_a_write_carries(), test_the_task_gives_the_marker_only_for_xss_and_open_redirect()

### Community 211 - "Security assessment dvwa standard 0.1.0 (19)"
Cohesion: 0.29
Nodes (7): abuse_cases, attack_surface, components, instances, mitigations, threats, added

### Community 212 - "Security assessment dvwa standard 0.1.0 (20)"
Cohesion: 0.29
Nodes (7): steps, controls_found, finding_id, outcome, step, unverified, verdict

### Community 213 - "Security assessment dvwa standard 0.1.0 (21)"
Cohesion: 0.33
Nodes (7): Finding class: Cross-Site Request Forgery (CSRF), Control 6.2.2 Password Reset (Missing), Control category 6.8 Browser and Cross-Origin Controls (Weak), Control 6.8.1 Browser Security Headers and CORS/CSRF Posture (Weak), CWE-352, F-020 State-changing password change without CSRF protection (High), M-031 Add anti-CSRF protection to state-changing requests

### Community 214 - "auth"
Cohesion: 0.20
Nodes (9): login_url, password_env, password_field, username_env, username_field, identities, auth, method (+1 more)

### Community 215 - "Verification (9)"
Cohesion: 0.29
Nodes (7): technical_review, inspected_steps, issues, reason, reviews, rounds, status

### Community 216 - "auth"
Cohesion: 0.20
Nodes (9): login_url, password_env, password_field, username_env, username_field, identities, auth, method (+1 more)

### Community 217 - "Tests guided (4)"
Cohesion: 0.40
Nodes (3): Confirmation, test_the_confirmation_is_still_asked_after_the_questions(), confirm()

### Community 218 - "dry"
Cohesion: 0.22
Nodes (10): name, needs, runs-on, strategy, timeout-minutes, dry, strategy, fail-fast (+2 more)

### Community 219 - "test_several_repositories.py"
Cohesion: 0.14
Nodes (17): _inventory(), load_plans(), qualified(), walk(), repository_labels(), _assessment(), _finding(), _service() (+9 more)

### Community 220 - "test_own_access.py"
Cohesion: 0.06
Nodes (58): _created_ids(), Analysis: why so many findings end inconclusive, and a different approach (2026-12-08), Done: refusals that lead to an accepted form (fix, no new requirement), Proposed next steps (need a requirement first), Where an inconclusive result comes from, _change(), _change_controller(), changed() (+50 more)

### Community 221 - "test_result_times.py"
Cohesion: 0.28
Nodes (11): build_annotations(), merge_reports(), _tested_build(), exported(), report(), row(), test_legacy_fallback_remains_the_original_report_time_across_multiple_merges(), test_resume_preserves_test_times_and_updates_only_retested_findings() (+3 more)

### Community 222 - ".headers"
Cohesion: 0.27
Nodes (3): execution_context(), on_marker(), _Redactor

### Community 223 - "Security assessment dvwa standard 0.1.0 (22)"
Cohesion: 0.40
Nodes (5): open_registration_resolution, disputed, evidence, open, reason

### Community 224 - "Security assessment dvwa standard 0.1.0 (23)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 225 - "Security assessment (22)"
Cohesion: 0.40
Nodes (5): open_registration_resolution, disputed, evidence, open, reason

### Community 226 - "Security assessment (23)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 227 - "Security assessment.annotated (17)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 228 - "HostReply"
Cohesion: 0.06
Nodes (29): Planner, agent_registry(), _code(), failure(), FailureDebug, _message(), _now(), run_identity() (+21 more)

### Community 229 - "model_data"
Cohesion: 0.18
Nodes (10): credential_text(), _mask_text(), quoted(), model_data(), clean_text(), remember(), walk(), _private_text() (+2 more)

### Community 230 - "verdict_sentence"
Cohesion: 0.25
Nodes (5): _blocked_lead(), comparison_summary(), verdict_sentence(), weakness(), test_a_not_confirmed_image_names_the_reason_the_report_gives()

### Community 231 - "env"
Cohesion: 0.22
Nodes (9): ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN, COMMIT_MESSAGE, E2E_COST, E2E_MODE, HAS_TOKEN, LIVE_INPUT, POC (+1 more)

### Community 232 - "hashlib"
Cohesion: 0.36
Nodes (3): run(), send(), _body_text()

### Community 233 - "Security assessment (27)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 234 - "injection_check"
Cohesion: 0.18
Nodes (7): injection_check(), _name_check(), shows_number(), test_a_login_status_flip_without_the_auth_form_points_to_it(), test_status_only_answers_do_not_meet_arithmetic_proof(), _arithmetic(), test_each_computed_result_stands_as_a_whole_number_in_its_own_answer_only()

### Community 235 - "evidence_verifier"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, evidence_verifier

### Community 236 - "Security assessment dvwa standard 0.1.0 (24)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_deriver

### Community 237 - "Security assessment dvwa standard 0.1.0 (25)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_verifier

### Community 238 - "Security assessment dvwa standard 0.1.0 (26)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, actor_discoverer

### Community 239 - "Security assessment dvwa standard 0.1.0 (27)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 240 - "Security assessment dvwa standard 0.1.0 (28)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architecture_analyst

### Community 241 - "Security assessment dvwa standard 0.1.0 (29)"
Cohesion: 0.50
Nodes (4): resolved, instances, reason_by_id, threats

### Community 242 - "Security assessment dvwa standard 0.1.0 (30)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 243 - "Security assessment dvwa standard 0.1.0 (31)"
Cohesion: 0.50
Nodes (4): post_stride_synthesizer, model, reasoning_effort, requested_model

### Community 244 - "Security assessment dvwa standard 0.1.0 (32)"
Cohesion: 0.50
Nodes (4): recon_scanner, model, reasoning_effort, requested_model

### Community 245 - "Security assessment dvwa standard 0.1.0 (33)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 246 - "Security assessment dvwa standard 0.1.0 (34)"
Cohesion: 0.50
Nodes (4): threat_merger, model, reasoning_effort, requested_model

### Community 247 - "Security assessment dvwa standard 0.1.0 (35)"
Cohesion: 0.50
Nodes (4): triage_validator, model, reasoning_effort, requested_model

### Community 248 - "Security assessment dvwa standard 0.1.0 (36)"
Cohesion: 0.50
Nodes (4): trust_boundary_analyst, model, reasoning_effort, requested_model

### Community 249 - "Security assessment (30)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 250 - "stride_analyzer"
Cohesion: 0.50
Nodes (4): stride_analyzer, model, reasoning_effort, requested_model

### Community 251 - "xss_frame"
Cohesion: 0.25
Nodes (5): xss_frame(), test_xss_frame_draws_the_kind_of_dialog_that_ran(), test_xss_frame_draws_the_recorded_dialog_and_escapes_every_text(), test_xss_frame_highlights_the_marker_parts_and_says_the_framed_dialog_proves_execution(), test_xss_frame_without_a_dialog_draws_none()

### Community 252 - "Security assessment (33)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 253 - "finding_ref"
Cohesion: 0.25
Nodes (8): cwe, id, instance, match_key, title, variant, variant_digest, finding_ref

### Community 254 - "Security assessment (35)"
Cohesion: 0.50
Nodes (4): triage_validator, model, reasoning_effort, requested_model

### Community 255 - "e2e.yml"
Cohesion: 0.25
Nodes (7): concurrency, cancel-in-progress, group, jobs, name, permissions, contents

### Community 256 - "Security assessment.annotated (18)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_verifier

### Community 257 - "Security assessment.annotated (19)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 258 - "Security assessment.annotated (20)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architecture_analyst

### Community 259 - "Security assessment.annotated (21)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, control_analyst

### Community 260 - "Security assessment.annotated (22)"
Cohesion: 0.50
Nodes (4): unanalysed_source, examples, files, reason

### Community 261 - "Security assessment.annotated (23)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 262 - "Security assessment.annotated (24)"
Cohesion: 0.50
Nodes (4): post_stride_synthesizer, model, reasoning_effort, requested_model

### Community 263 - "Security assessment.annotated (25)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 264 - "Security assessment.annotated (26)"
Cohesion: 0.50
Nodes (4): stride_analyzer, model, reasoning_effort, requested_model

### Community 265 - "Security assessment.annotated (27)"
Cohesion: 0.50
Nodes (4): threat_merger, model, reasoning_effort, requested_model

### Community 266 - "Security assessment.annotated (28)"
Cohesion: 0.50
Nodes (4): trust_boundary_analyst, model, reasoning_effort, requested_model

### Community 267 - "plan"
Cohesion: 0.25
Nodes (8): plan, live, live_matrix, matrix, name, outputs, runs-on, timeout-minutes

### Community 268 - "Security assessment dvwa standard 0.1.0 (37)"
Cohesion: 0.67
Nodes (3): completed_at, yaml_sha256, enrichment_pass

### Community 269 - "Security assessment dvwa standard 0.1.0 (38)"
Cohesion: 0.67
Nodes (3): branch, commit_sha, git

### Community 270 - "Security assessment dvwa standard 0.1.0 (39)"
Cohesion: 0.67
Nodes (3): opt_in_actors_not_enabled, id, scope_note

### Community 271 - "Security assessment dvwa standard 0.1.0 (40)"
Cohesion: 0.67
Nodes (3): undecided_targets, component, target

### Community 272 - "Security assessment dvwa standard 0.1.0 (41)"
Cohesion: 0.67
Nodes (3): unexamined_source, component, files

### Community 277 - "End-to-end PoCs"
Cohesion: 0.29
Nodes (6): Current PoCs, End-to-end PoCs, Files of a PoC, In GitHub Actions, Not confirmed, by reason, Run

### Community 278 - "Security assessment.annotated (29)"
Cohesion: 0.67
Nodes (3): completed_at, yaml_sha256, enrichment_pass

### Community 279 - "Security assessment.annotated (30)"
Cohesion: 0.67
Nodes (3): branch, commit_sha, git

### Community 280 - "Security assessment.annotated (31)"
Cohesion: 0.67
Nodes (3): opt_in_actors_not_enabled, id, scope_note

### Community 281 - "Security assessment.annotated (32)"
Cohesion: 0.67
Nodes (3): undecided_targets, component, target

### Community 282 - "Security assessment.annotated (33)"
Cohesion: 0.67
Nodes (3): unexamined_source, component, files

### Community 284 - "evidence"
Cohesion: 0.29
Nodes (7): kind, marked, note, path, redacted, sha256, evidence

### Community 285 - "live"
Cohesion: 0.29
Nodes (7): live, environment, if, name, needs, runs-on, timeout-minutes

### Community 288 - "VER-011: Prove injection without exfiltration"
Cohesion: 0.28
Nodes (13): T-004 SQL injection in product search (confirmed, 2 variants, engine error), T-033 NoSQL injection in product reviews $where (confirmed, 2 variants), T-034 NoSQL injection in order tracking $where predicate (confirmed, 2 variants), Loopback callback listener, Test agent (model-driven), VER-011: Prove injection without exfiltration, VER-012: Prove traversal, redirect, and SSRF with harmless markers, VER-043: Leave the attack path to the test agent (+5 more)

### Community 289 - "._billed_call"
Cohesion: 0.20
Nodes (4): HostCallError, _now(), _passing(), _PassingFailure

### Community 290 - "idor-orders/poc.sh"
Cohesion: 0.33
Nodes (5): E2E_CUST_A_PASS, E2E_CUST_A_USER, E2E_CUST_B_PASS, E2E_CUST_B_USER, poc.sh script

### Community 298 - "juice-shop/poc.sh"
Cohesion: 0.33
Nodes (5): E2E_CUST_A_PASS, E2E_CUST_A_USER, E2E_CUST_B_PASS, E2E_CUST_B_USER, poc.sh script

### Community 300 - "Requirements for AppSec Verifier (requirements.md)"
Cohesion: 0.24
Nodes (11): Cross-run keys per finding (normalized file and CWE), Requirements for AppSec Verifier (requirements.md), AppSec Analyzer (static assessment tool), Cross-run stable key (<normalized-file>|<cwe-family>), VER-007: Preserve the link to the finding, VER-021: Offer a result for the Analyzer to re-ingest, VER-037: Update an earlier report, VER-038: Write the assessment report with the verification results (+3 more)

### Community 301 - "run_poc.sh"
Cohesion: 0.33
Nodes (5): PORT, run_poc.sh script, TARGET, WINDOW_FROM, WINDOW_UNTIL

### Community 302 - "steps"
Cohesion: 0.33
Nodes (6): file, steps, poc, decisive, line, step

### Community 303 - "LoopbackReceiver"
Cohesion: 0.21
Nodes (5): LoopbackReceiver, _get(), test_the_loopback_listener_answers_only_its_own_path_and_state(), browser(), test_the_loopback_listener_binds_only_to_127_0_0_1_and_gives_up_in_time()

### Community 306 - "test_planning_changes.py"
Cohesion: 0.04
Nodes (51): take_sink(), replace(), _select(), plans_from(), add_quick(), category_order(), dependency_order(), _ease() (+43 more)

### Community 307 - "_isolation_problem"
Cohesion: 0.50
Nodes (4): _isolation_problem(), test_isolation_probe_runs_unshare_with_the_namespace_flags(), test_without_network_isolation_the_browser_is_unavailable(), _which()

### Community 308 - "on"
Cohesion: 0.40
Nodes (5): on, push, workflow_dispatch, branches, paths

### Community 309 - "preparation_endpoints"
Cohesion: 0.50
Nodes (3): preparation_endpoints(), test_explicit_requests_do_not_pick_up_other_resources_at_the_same_generator_line(), test_improper_authorization_gets_the_owner_s_preparation_like_idor()

### Community 310 - "planning"
Cohesion: 0.50
Nodes (4): hypothesis, path, step, planning

### Community 311 - "eligibility"
Cohesion: 0.67
Nodes (3): reason, status, eligibility

### Community 312 - "target_location"
Cohesion: 0.67
Nodes (3): target_location, source_file, source_line

### Community 313 - "timing"
Cohesion: 0.67
Nodes (3): timing, finished, started

### Community 329 - "test_endpoints.py"
Cohesion: 0.09
Nodes (27): finding_endpoints(), test_a_finding_at_the_registration_or_at_the_handler_definition_names_the_entry_point(), test_a_path_that_is_not_the_targets_request_is_not_taken_for_one(), test_a_request_named_in_the_text_takes_the_attack_surface_template_and_its_login(), test_a_request_without_a_matching_entry_is_kept_once_without_a_login_claim(), test_a_route_id_of_the_finding_or_an_instance_names_the_entry_point_that_lists_it(), test_a_route_id_the_attack_surface_does_not_list_or_a_malformed_one_names_nothing(), test_a_url_named_without_a_method_does_not_widen_a_resolved_request() (+19 more)

## Ambiguous Edges - Review These
- `status` → `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: conceptually_related_to
- `verification.yaml` → `appsec-assessment.yaml (assessment input)`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: semantically_similar_to
- `VER-042: Review evidence clarity` → `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`  [AMBIGUOUS]
  specs/changes/evidence-review/proposal.md · relation: conceptually_related_to
- `VER-013: State each verdict and its confidence` → `Summary and overview table of selected findings`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: conceptually_related_to
- `F-002 SQL injection (High)` → `TC-INPUT-01 Database queries are parameterized`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-022 SQL injection (High)` → `TC-INPUT-01 Database queries are parameterized`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `M-024: Use trusted client IPs for rate limiting (P2, effort Low)` → `M-061: Log REMOTE_ADDR unless proxy is trusted (P3, effort Low)`  [AMBIGUOUS]
  examples/dvwa/security-assessment.md · relation: semantically_similar_to
- `F-003 Unsalted MD5 password hashing (High)` → `TC-CRYPTO-01 Cryptographic primitives are current and not hand-rolled`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-015 Non-cryptographic RNG for a secret/token (High)` → `TC-CRYPTO-02 Secrets and tokens use cryptographic randomness and are not derived from public data`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-024 Hardcoded weak MariaDB root and user passwords in compose file (High)` → `TC-DATA-03 Secrets are not embedded in code, client bundles, or deployment files`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-054 Broken hash primitive (Medium)` → `TC-CRYPTO-01 Cryptographic primitives are current and not hand-rolled`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `W-010 Missing Workflow Permissions Block` → `Control category 6.4 Authorization Controls (Weak)`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-006 Database errors and PHP errors displayed to clients (Medium)` → `TC-AUDIT-01 Security-relevant actions are logged, and logs and errors do not leak data`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references

## Knowledge Gaps
- **208 isolated node(s):** `E2E_CUST_A_USER`, `E2E_CUST_A_PASS`, `E2E_CUST_B_USER`, `E2E_CUST_B_PASS`, `E2E_CUST_A_USER` (+203 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 3201 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **33 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AgentProbe` connect `Guarded HTTP client and probes` to `Agent tools tests`, `Request derivation tests`, `copy`, `_ctx`, `Run budget and limits`, `Run progress tests`, `Endpoint`, `test_verification_flow.py`, `Endpoint`, `test_cost_followup.py`, `test_priority1_coverage.py`, `PoC render tests`, `Tests existing record`, `Tests host anthropic`, `loop.py`, `_login_ctx`, `test_planning_changes.py`, `Tests technical review`, `Limits`, `_confirm`, `test_priority1_coverage.py`, `test_access_without_credentials.py`, `hosts.py`, `test_cost_followup.py`, `test_engine_error_confirms_nosql_injection`, `test_own_access.py`, `HostReply`, `Tests name test`, `_inj_ctx`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Are the 129 inferred relationships involving `ToolError` (e.g. with `Controller` and `AgentProbe`) actually correct?**
  _`ToolError` has 129 INFERRED edges - model-reasoned connections that need verification._
- **What connects `E2E_CUST_A_USER`, `E2E_CUST_A_PASS`, `E2E_CUST_B_USER` to the rest of the system?**
  _208 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Agent tools tests` be split into smaller, more focused modules?**
  _Cohesion score 0.0259057542031731 - nodes in this community are weakly interconnected._
- **Why does `Limits` connect `Limits` to `Agent tools tests`, `test_hosts.py`, `cli.py`, `test_preflight_checks.py`, `test_evidence_review.py`, `copy`, `Proof of concept tests`, `_ctx`, `Run budget and limits`, `Transport`, `Run progress tests`, `Endpoint`, `test_verification_flow.py`, `Parallel execution deadlines`, `execution_deadline`, `Auth flow tests`, `Endpoint`, `Recorder`, `Browser live tests`, `test_report.py`, `Failure handling tests`, `Test accounts`, `ProbeResult`, `HTML login`, `Guided run`, `PoC render tests`, `Guarded HTTP client and probes`, `Tests host anthropic`, `test_planning_changes.py`, `run_verification`, `Tests technical review`, `Tests auth`, `Tests earlier confirmations`, `test_endpoints.py`, `httpx_transport.py`, `HostReply`, `Tests login program`, `test_progress.py`, `Tests budget prompt`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `status` and `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `verification.yaml` and `appsec-assessment.yaml (assessment input)`?**
  _Edge tagged AMBIGUOUS (relation: semantically_similar_to) - confidence is low._