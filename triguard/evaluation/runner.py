"""
Evaluation Runner - Orchestrates TriGuard evaluation

Handles data loading, case preparation, sampling, and analysis execution.
"""
import re
import json
import random
import threading
from pathlib import Path
from typing import List, Tuple, Optional, Dict, Set
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed

from triguard.config import TriGuardConfig
from triguard.adapters import get_sast_adapter, SASTAlert
from triguard.adapters.base import GenericRuleKB
from triguard.evaluation.groundtruth_loader import BenchmarkGroundTruthLoader, GroundtruthCase
from triguard.evaluation.metrics import EvaluationMetrics
from triguard.analysis.rule_defects import rule_defects_from_results


@dataclass
class EvaluationCase:
    """A single evaluation case"""
    alert: SASTAlert
    ground_truth: Optional[GroundtruthCase] = None

    @property
    def is_fp_by_ground_truth(self) -> Optional[bool]:
        """Determine if this is a false positive based on ground truth"""
        if self.ground_truth is None:
            return None
        return self.ground_truth.label == "FP"


@dataclass
class TriGuardResult:
    """TriGuard analysis result for a single case"""
    alert_id: str
    verdict: str  # TP, FP, UNKNOWN
    explanation: str
    failure_type: Optional[str] = None
    failure_reason: str = ""
    tool_calls: int = 0
    trace_file: Optional[str] = None
    # Raw output of each checking phase
    phase_outputs: Optional[Dict[str, str]] = None
    # Rule id and rule-level I-M signal feeding the rule-defect set G
    rule_id: Optional[str] = None
    im_consistent: Optional[bool] = None


@dataclass
class EvaluationResult:
    """Overall evaluation result"""
    total_alerts: int = 0
    total_evaluated: int = 0

    # TriGuard performance metrics
    true_positives: int = 0  # TriGuard correctly identified FP
    false_positives: int = 0  # TriGuard incorrectly identified FP (was actually TP)
    false_negatives: int = 0  # TriGuard missed FP (said TP when it was FP)
    true_negatives: int = 0  # TriGuard correctly identified TP
    unknown: int = 0

    # By vulnerability type
    by_type: Dict[str, 'EvaluationResult'] = field(default_factory=dict)

    # Detailed results
    details: List[Dict] = field(default_factory=list)

    # Rule-level defect set G (rule-level output): [{rule_id, defect_type, n_warnings, reason}]
    rule_defects: List[Dict] = field(default_factory=list)

    @property
    def precision(self) -> float:
        """Precision = TP / (TP + FP)"""
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        """Recall = TP / (TP + FN)"""
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        """F1 = 2 * (P * R) / (P + R)"""
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def accuracy(self) -> float:
        """Accuracy = (TP + TN) / Total"""
        total = self.true_positives + self.false_positives + \
                self.false_negatives + self.true_negatives
        return (self.true_positives + self.true_negatives) / total if total > 0 else 0.0

    def to_metrics(self) -> EvaluationMetrics:
        """Convert to EvaluationMetrics"""
        by_type_metrics: Dict[str, EvaluationMetrics] = {}
        for cat, type_result in self.by_type.items():
            by_type_metrics[cat] = EvaluationMetrics(
                total=type_result.total_evaluated,
                true_positives=type_result.true_positives,
                false_positives=type_result.false_positives,
                false_negatives=type_result.false_negatives,
                true_negatives=type_result.true_negatives,
                precision=type_result.precision,
                recall=type_result.recall,
                f1_score=type_result.f1_score,
                accuracy=type_result.accuracy,
            )

        return EvaluationMetrics(
            total=self.total_evaluated,
            true_positives=self.true_positives,
            false_positives=self.false_positives,
            false_negatives=self.false_negatives,
            true_negatives=self.true_negatives,
            precision=self.precision,
            recall=self.recall,
            f1_score=self.f1_score,
            accuracy=self.accuracy,
            by_type=by_type_metrics or None
        )


class AlertMatcher:
    """Match alerts with ground truth"""

    def __init__(self, gt_loader: BenchmarkGroundTruthLoader):
        self.gt_loader = gt_loader

    def match(self, alerts: List[SASTAlert]) -> List[EvaluationCase]:
        """Match alerts with ground truth"""
        cases = []
        for alert in alerts:
            gt = None
            if alert.test_name:
                gt = self.gt_loader.get(alert.test_name)

            cases.append(EvaluationCase(alert=alert, ground_truth=gt))
        return cases

    def get_fps(self, cases: List[EvaluationCase]) -> List[EvaluationCase]:
        """Get false positive cases"""
        return [c for c in cases if c.is_fp_by_ground_truth is True]

    def get_tps(self, cases: List[EvaluationCase]) -> List[EvaluationCase]:
        """Get true positive cases"""
        return [c for c in cases if c.is_fp_by_ground_truth is False]


class EvaluationRunner:
    """Main evaluation runner"""

    def __init__(self, config: TriGuardConfig):
        """
        Initialize evaluation runner.

        Args:
            config: TriGuard configuration
        """
        self.config = config
        self._sast_adapter = None
        self._gt_loader = None
        self._agent = None
        self._rule_kb = None
        self._im_cache = None  # I-M analysis cache
        self._agent_class = None  # optional override of the agent class (e.g. BaselineAgent)

    @property
    def rule_kb(self) -> GenericRuleKB:
        """Lazy initialize rule knowledge base"""
        if self._rule_kb is None:
            kb_path = self.config.sast_tool.rules_knowledge_base
            self._rule_kb = GenericRuleKB(kb_path)
        return self._rule_kb

    def _get_rule_cwes(self, rule_id: str) -> Set[str]:
        """Get CWE IDs for a rule (normalized to numbers only)"""
        intent = self.rule_kb.get_intent(rule_id)
        cwes = set()
        for cwe in intent.cwe_ids:
            # Normalize CWE-089 -> 89
            match = re.search(r'CWE-0*(\d+)', cwe)
            if match:
                cwes.add(match.group(1))
        return cwes

    @property
    def sast_adapter(self):
        """Lazy initialize SAST adapter"""
        if self._sast_adapter is None:
            self._sast_adapter = get_sast_adapter(self.config.sast_tool.name)
        return self._sast_adapter

    @property
    def gt_loader(self) -> BenchmarkGroundTruthLoader:
        """Lazy initialize ground truth loader"""
        if self._gt_loader is None:
            self._gt_loader = BenchmarkGroundTruthLoader(
                self.config.ground_truth.file,
                self.config.ground_truth
            )
        return self._gt_loader

    @property
    def agent(self):
        """Lazy initialize TriGuard agent"""
        if self._agent is None:
            from triguard.agent import TriGuardAgent
            self._agent = TriGuardAgent(
                llm_provider=self.config.llm.provider,
                model=self.config.llm.model,
                project_root=self.config.project.root,
                verbose=self.config.analysis.verbose,
                enable_logging=self.config.output.trace,  # Enable trace logging
                **self._full_trace_kwargs(),
                **self._sampling_kwargs()
            )
        return self._agent

    def _full_trace_kwargs(self) -> dict:
        # Only passed when enabled, so agent classes without the option still work.
        return {"full_trace": True} if self.config.output.full_trace else {}

    def _sampling_kwargs(self) -> dict:
        # llm.temperature / llm.max_tokens from the config; unset values are not
        # passed, so the provider applies its own default.
        llm = self.config.llm
        kwargs = {}
        if llm.temperature is not None:
            kwargs["temperature"] = llm.temperature
        if llm.max_tokens is not None:
            kwargs["max_tokens"] = llm.max_tokens
        return kwargs

    @property
    def im_cache(self):
        """Lazy initialize I-M cache"""
        if self._im_cache is None:
            from triguard.agent.im_cache import IMCache
            cache_dir = str(Path(self.config.output.dir) / ".im_cache")
            self._im_cache = IMCache(
                persistent=True,
                cache_dir=cache_dir,
                model=self.config.llm.model
            )
        return self._im_cache

    def load_completed_results(self) -> Dict[str, TriGuardResult]:
        """
        Load completed results from existing trace files.

        Returns:
            Dict mapping test_name to TriGuardResult
        """
        completed = {}
        traces_dir = Path(self.config.output.dir) / "traces"

        if not traces_dir.exists():
            return completed

        for trace_file in traces_dir.glob("*_trace.json"):
            try:
                with open(trace_file, 'r') as f:
                    trace = json.load(f)

                # Extract test name from alert_id (e.g., "BenchmarkTest00001_1" -> "BenchmarkTest00001")
                alert_id = trace.get('alert_id', '')
                # Test name is the part before the last underscore followed by a number
                parts = alert_id.rsplit('_', 1)
                if len(parts) == 2 and parts[1].isdigit():
                    test_name = parts[0]
                else:
                    test_name = alert_id

                result_data = trace.get('result', {})
                verdict = result_data.get('verdict', 'UNKNOWN')

                # Only consider valid completed results
                if verdict in ('TP', 'FP', 'UNKNOWN'):
                    completed[test_name] = TriGuardResult(
                        alert_id=alert_id,
                        verdict=verdict,
                        explanation=result_data.get('explanation', ''),
                        failure_type=result_data.get('failure_type'),
                        failure_reason=result_data.get('failure_reason', ''),
                        tool_calls=trace.get('metrics', {}).get('tool_calls', 0),
                        trace_file=str(trace_file),
                        rule_id=trace.get('metadata', {}).get('alert', {}).get('rule_id'),
                        im_consistent=result_data.get('im_consistent')
                    )
            except Exception as e:
                print(f"  Warning: Failed to load trace {trace_file}: {e}")

        return completed

    def load_data(self) -> Tuple[List[SASTAlert], BenchmarkGroundTruthLoader]:
        """
        Load alerts and ground truth.

        Returns:
            Tuple of (alerts, ground_truth_loader)
        """
        alerts = self.sast_adapter.parse(self.config.sast_tool.result_file)

        # Filter to benchmark alerts only
        alerts = [a for a in alerts if a.test_name is not None]

        return alerts, self.gt_loader

    def prepare_cases(self, alerts: List[SASTAlert]) -> List[EvaluationCase]:
        """
        Match alerts with ground truth and apply sampling.

        Only keeps alerts where the rule's CWE matches the ground truth CWE.
        Deduplicates by (test_name, cwe) to count each test case only once.

        Args:
            alerts: List of SAST alerts

        Returns:
            List of evaluation cases
        """
        # Match with ground truth
        matcher = AlertMatcher(self.gt_loader)
        all_cases = matcher.match(alerts)

        # Filter: only keep alerts where rule CWE matches ground truth CWE
        # Also deduplicate by (test_name, cwe) - only keep one alert per test case
        seen_test_cwe_pairs: Set[Tuple[str, int]] = set()
        cases = []

        for case in all_cases:
            if case.ground_truth is None:
                continue

            # Get rule's CWEs
            rule_cwes = self._get_rule_cwes(case.alert.rule_id)
            gt_cwe = str(case.ground_truth.cwe)

            # Only include if rule CWE matches ground truth CWE
            if gt_cwe not in rule_cwes:
                continue

            # Deduplicate by (test_name, cwe)
            test_cwe_key = (case.alert.test_name, case.ground_truth.cwe)
            if test_cwe_key in seen_test_cwe_pairs:
                continue

            seen_test_cwe_pairs.add(test_cwe_key)
            cases.append(case)

        # Apply filters
        sampling = self.config.sampling

        if sampling.vuln_type:
            cases = [
                c for c in cases
                if c.ground_truth and c.ground_truth.vulnerability_type == sampling.vuln_type
            ]

        if sampling.fps_only:
            cases = [c for c in cases if c.is_fp_by_ground_truth is True]
        elif sampling.tps_only:
            cases = [c for c in cases if c.is_fp_by_ground_truth is False]

        # Apply sampling
        if sampling.size:
            random.seed(sampling.seed)

            if sampling.strategy == "balanced":
                fp_cases = [c for c in cases if c.is_fp_by_ground_truth is True]
                tp_cases = [c for c in cases if c.is_fp_by_ground_truth is False]

                sample_per_class = sampling.size // 2
                sampled_fps = random.sample(fp_cases, min(sample_per_class, len(fp_cases)))
                sampled_tps = random.sample(tp_cases, min(sample_per_class, len(tp_cases)))
                cases = sampled_fps + sampled_tps
                random.shuffle(cases)
            else:
                cases = random.sample(cases, min(sampling.size, len(cases)))

        return cases

    def run(self, cases: List[EvaluationCase]) -> Tuple[List[TriGuardResult], EvaluationResult]:
        """
        Run TriGuard analysis on cases.

        Args:
            cases: List of evaluation cases

        Returns:
            Tuple of (triguard_results, evaluation_result)
        """
        from triguard.agent import AlertContext

        results = []
        eval_result = EvaluationResult(total_alerts=len(cases))

        for i, case in enumerate(cases):
            alert = case.alert
            print(f"\n[{i+1}/{len(cases)}] Analyzing {alert.test_name or alert.file_path}...")
            print(f"  Rule: {alert.rule_id}")
            if case.ground_truth:
                print(f"  Ground Truth: {case.ground_truth.label}")

            # Build AlertContext
            alert_ctx = AlertContext(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                file_path=alert.file_path,
                line_number=alert.line_number,
                message=alert.message,
                severity=alert.severity,
                dataflow_path=alert.dataflow,  # analyzer's source -> sink steps (first code flow)
            )

            # Analyze
            try:
                # Pass output_dir to enable trace logging
                output_dir = self.config.output.dir if self.config.output.trace else None

                # Check I-M cache for this rule
                cached_im_context = None
                if self.im_cache.has(alert.rule_id):
                    cached_im_context = self.im_cache.to_prompt_context(alert.rule_id)
                    print(f"  [I-M Cache HIT] Reusing I-M analysis for {alert.rule_id}")

                agent_result = self.agent.analyze(
                    alert_ctx,
                    max_iterations=self.config.analysis.max_iterations,
                    output_dir=output_dir,
                    cached_im_context=cached_im_context
                )

                # Store I-M result in cache if this was a fresh analysis
                if not cached_im_context:
                    im_cache_data = agent_result.get('im_cache_data')
                    if im_cache_data:
                        self.im_cache.put(
                            rule_id=alert.rule_id,
                            intent=im_cache_data.get('intent', {}),
                            mechanism=im_cache_data.get('mechanism', {}),
                            im_consistent=im_cache_data.get('im_consistent', True),
                            im_issues=im_cache_data.get('im_issues', []),
                            im_evidence=im_cache_data.get('im_evidence', [])
                        )
                        print(f"  [I-M Cache STORE] Cached I-M analysis for {alert.rule_id}")

                triguard_result = TriGuardResult(
                    alert_id=alert_ctx.alert_id,
                    verdict=agent_result.get('verdict', 'UNKNOWN'),
                    explanation=agent_result.get('explanation', ''),
                    failure_type=agent_result.get('failure_type'),
                    failure_reason=agent_result.get('failure_reason', ''),
                    tool_calls=len(agent_result.get('tool_calls', [])),
                    trace_file=agent_result.get('trace_file'),
                    phase_outputs=agent_result.get('phase_outputs'),
                    rule_id=alert.rule_id,
                    im_consistent=agent_result.get('im_consistent')
                )
            except Exception as e:
                print(f"  Error: {e}")
                triguard_result = TriGuardResult(
                    alert_id=alert_ctx.alert_id,
                    verdict='UNKNOWN',
                    explanation=f"Error: {str(e)}"
                )

            results.append(triguard_result)
            self._update_eval_result(eval_result, case, triguard_result)
            print(f"  TriGuard: {triguard_result.verdict}")

        eval_result.total_evaluated = len(results)

        # Print I-M Cache statistics
        if self._im_cache:
            stats = self.im_cache.get_stats()
            print(f"\n[I-M Cache Stats] Hits: {stats['hits']}, Misses: {stats['misses']}, "
                  f"Cached Rules: {stats['cached_rules']}, Hit Rate: {stats['hit_rate']:.1%}")


        # Rule-defect set G (rule-level output): I-M-inconsistent rules (seeded from
        # the once-per-rule I-M cache) + rules with systematic M-O failures.
        eval_result.rule_defects = rule_defects_from_results(
            results,
            im_inconsistent_rules=self.im_cache.get_inconsistent_rules() if self._im_cache else [],
        )

        return results, eval_result

    def run_parallel(
        self,
        cases: List[EvaluationCase],
        max_workers: int = 5,
        resume: bool = False
    ) -> Tuple[List[TriGuardResult], EvaluationResult]:
        """
        Run TriGuard analysis on cases in parallel.

        Args:
            cases: List of evaluation cases
            max_workers: Maximum number of concurrent workers (default: 5)
            resume: If True, skip cases that have completed trace files

        Returns:
            Tuple of (triguard_results, evaluation_result)
        """
        from triguard.agent import TriGuardAgent, AlertContext

        eval_result = EvaluationResult(total_alerts=len(cases))
        results_dict: Dict[int, TriGuardResult] = {}  # index -> result
        results_lock = threading.Lock()
        progress_lock = threading.Lock()

        # Load completed results if resuming
        completed_results: Dict[str, TriGuardResult] = {}
        cases_to_run: List[Tuple[int, EvaluationCase]] = []

        if resume:
            completed_results = self.load_completed_results()
            print(f"[Resume] Found {len(completed_results)} completed cases in traces")

            for idx, case in enumerate(cases):
                test_name = case.alert.test_name
                if test_name in completed_results:
                    # Use cached result
                    results_dict[idx] = completed_results[test_name]
                else:
                    cases_to_run.append((idx, case))

            print(f"[Resume] Skipping {len(completed_results)} completed, running {len(cases_to_run)} remaining")
        else:
            cases_to_run = [(idx, case) for idx, case in enumerate(cases)]

        completed_count = [len(results_dict)]  # Start with already completed count

        agent_cls = self._agent_class or TriGuardAgent

        def create_agent():
            """Create a new agent instance for each worker"""
            return agent_cls(
                llm_provider=self.config.llm.provider,
                model=self.config.llm.model,
                project_root=self.config.project.root,
                verbose=False,  # Reduce noise in parallel mode
                enable_logging=self.config.output.trace,
                **self._full_trace_kwargs(),
                **self._sampling_kwargs()
            )

        def analyze_case(idx: int, case: EvaluationCase) -> Tuple[int, TriGuardResult]:
            """Analyze a single case (runs in worker thread)"""
            alert = case.alert
            agent = create_agent()  # Each worker gets its own agent

            # Build AlertContext
            alert_ctx = AlertContext(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                file_path=alert.file_path,
                line_number=alert.line_number,
                message=alert.message,
                severity=alert.severity,
                dataflow_path=alert.dataflow,  # analyzer's source -> sink steps (first code flow)
            )

            try:
                output_dir = self.config.output.dir if self.config.output.trace else None

                # Check I-M cache (thread-safe)
                cached_im_context = None
                if self.im_cache.has(alert.rule_id):
                    cached_im_context = self.im_cache.to_prompt_context(alert.rule_id)

                agent_result = agent.analyze(
                    alert_ctx,
                    max_iterations=self.config.analysis.max_iterations,
                    output_dir=output_dir,
                    cached_im_context=cached_im_context
                )

                # Store I-M result in cache if fresh analysis (thread-safe)
                if not cached_im_context:
                    im_cache_data = agent_result.get('im_cache_data')
                    if im_cache_data:
                        self.im_cache.put(
                            rule_id=alert.rule_id,
                            intent=im_cache_data.get('intent', {}),
                            mechanism=im_cache_data.get('mechanism', {}),
                            im_consistent=im_cache_data.get('im_consistent', True),
                            im_issues=im_cache_data.get('im_issues', []),
                            im_evidence=im_cache_data.get('im_evidence', [])
                        )

                triguard_result = TriGuardResult(
                    alert_id=alert_ctx.alert_id,
                    verdict=agent_result.get('verdict', 'UNKNOWN'),
                    explanation=agent_result.get('explanation', ''),
                    failure_type=agent_result.get('failure_type'),
                    failure_reason=agent_result.get('failure_reason', ''),
                    tool_calls=len(agent_result.get('tool_calls', [])),
                    trace_file=agent_result.get('trace_file'),
                    phase_outputs=agent_result.get('phase_outputs'),
                    rule_id=alert.rule_id,
                    im_consistent=agent_result.get('im_consistent')
                )
            except Exception as e:
                triguard_result = TriGuardResult(
                    alert_id=alert_ctx.alert_id,
                    verdict='UNKNOWN',
                    explanation=f"Error: {str(e)}"
                )

            # Update progress
            with progress_lock:
                completed_count[0] += 1
                gt_label = case.ground_truth.label if case.ground_truth else "?"
                cache_status = "HIT" if cached_im_context else "MISS"
                print(f"[{completed_count[0]}/{len(cases)}] {alert.test_name} "
                      f"[{alert.rule_id}] GT:{gt_label} -> {triguard_result.verdict} "
                      f"(I-M:{cache_status})")

            return idx, triguard_result

        print(f"\nStarting parallel analysis with {max_workers} workers...")
        print(f"Total cases: {len(cases)}, To run: {len(cases_to_run)}\n")

        # Execute in parallel (only cases that need to run)
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(analyze_case, idx, case): idx
                for idx, case in cases_to_run
            }

            for future in as_completed(futures):
                try:
                    idx, result = future.result()
                    with results_lock:
                        results_dict[idx] = result
                except Exception as e:
                    idx = futures[future]
                    print(f"[ERROR] Case {idx} failed: {e}")
                    with results_lock:
                        results_dict[idx] = TriGuardResult(
                            alert_id=cases[idx].alert.alert_id,
                            verdict='UNKNOWN',
                            explanation=f"Worker error: {str(e)}"
                        )

        # Collect results in original order and update eval_result
        results = []
        resumed_count = 0
        for idx in range(len(cases)):
            result = results_dict.get(idx)
            if result:
                results.append(result)
                self._update_eval_result(eval_result, cases[idx], result)
                # Count resumed vs fresh results
                if resume and cases[idx].alert.test_name in completed_results:
                    resumed_count += 1

        eval_result.total_evaluated = len(results)

        if resume and resumed_count > 0:
            print(f"\n[Resume Summary] Resumed: {resumed_count}, Fresh: {len(results) - resumed_count}")

        # Print I-M Cache statistics
        if self._im_cache:
            stats = self.im_cache.get_stats()
            print(f"\n[I-M Cache Stats] Hits: {stats['hits']}, Misses: {stats['misses']}, "
                  f"Cached Rules: {stats['cached_rules']}, Hit Rate: {stats['hit_rate']:.1%}")


        # Rule-defect set G (rule-level output): I-M-inconsistent rules (seeded from
        # the once-per-rule I-M cache) + rules with systematic M-O failures.
        eval_result.rule_defects = rule_defects_from_results(
            results,
            im_inconsistent_rules=self.im_cache.get_inconsistent_rules() if self._im_cache else [],
        )

        return results, eval_result

    def _update_eval_result(
        self,
        eval_result: EvaluationResult,
        case: EvaluationCase,
        triguard_result: TriGuardResult
    ):
        """Update evaluation result with a single case"""
        detail = {
            'test_name': case.alert.test_name,
            'rule_id': case.alert.rule_id,
            'ground_truth': case.ground_truth.label if case.ground_truth else 'Unknown',
            'triguard_verdict': triguard_result.verdict,
            'category': case.ground_truth.vulnerability_type if case.ground_truth else 'unknown'
        }
        eval_result.details.append(detail)

        if case.ground_truth is None:
            return

        gt_is_fp = case.ground_truth.label == "FP"
        triguard_says_fp = triguard_result.verdict == 'FP'
        triguard_says_tp = triguard_result.verdict == 'TP'

        if triguard_result.verdict == 'UNKNOWN':
            eval_result.unknown += 1
        elif gt_is_fp and triguard_says_fp:
            eval_result.true_positives += 1
        elif not gt_is_fp and triguard_says_fp:
            eval_result.false_positives += 1
        elif gt_is_fp and triguard_says_tp:
            eval_result.false_negatives += 1
        elif not gt_is_fp and triguard_says_tp:
            eval_result.true_negatives += 1

        # By type statistics
        category = case.ground_truth.vulnerability_type
        if category not in eval_result.by_type:
            eval_result.by_type[category] = EvaluationResult()

        type_result = eval_result.by_type[category]
        if triguard_result.verdict == 'UNKNOWN':
            type_result.unknown += 1
        elif gt_is_fp and triguard_says_fp:
            type_result.true_positives += 1
        elif not gt_is_fp and triguard_says_fp:
            type_result.false_positives += 1
        elif gt_is_fp and triguard_says_tp:
            type_result.false_negatives += 1
        elif not gt_is_fp and triguard_says_tp:
            type_result.true_negatives += 1

        type_result.total_evaluated += 1
