"""
TriGuard Evaluation Module

Provides evaluation functionality including groundtruth loading,
alert matching, metrics calculation, and report generation.
"""
from triguard.evaluation.groundtruth_loader import (
    GroundtruthCase,
    BenchmarkGroundTruthLoader,
)
from triguard.evaluation.metrics import EvaluationMetrics
from triguard.evaluation.runner import (
    EvaluationRunner,
    EvaluationCase,
    EvaluationResult,
    TriGuardResult,
)
from triguard.evaluation.reporter import EvalReportGenerator

__all__ = [
    # Groundtruth loaders
    "GroundtruthCase",
    "BenchmarkGroundTruthLoader",
    # Metrics
    "EvaluationMetrics",
    # Runner
    "EvaluationRunner",
    "EvaluationCase",
    "EvaluationResult",
    "TriGuardResult",
    # Reporter
    "EvalReportGenerator",
]
