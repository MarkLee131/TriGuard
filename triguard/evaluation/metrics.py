"""
Evaluation Metrics - precision, recall, F1 and related metrics.
"""
from typing import Dict, List, Optional
from dataclasses import dataclass



@dataclass
class EvaluationMetrics:
    """Evaluation metrics"""
    # Basic counts
    total: int
    true_positives: int  # Known FPs that TriGuard labels FP
    false_positives: int  # Real TPs that TriGuard labels FP
    false_negatives: int  # Known FPs that TriGuard labels TP
    true_negatives: int  # Real TPs that TriGuard labels TP
    
    # Precision and recall
    precision: float  # TP / (TP + FP)
    recall: float  # TP / (TP + FN)
    f1_score: float  # 2 * (precision * recall) / (precision + recall)
    
    # Accuracy
    accuracy: float  # (TP + TN) / (TP + TN + FP + FN)
    
    # Per-vulnerability-type metrics
    by_type: Optional[Dict[str, 'EvaluationMetrics']] = None
    
    def to_dict(self) -> Dict:
        """Convert to a dict"""
        result = {
            "total": self.total,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "accuracy": self.accuracy,
        }
        
        if self.by_type:
            result["by_type"] = {
                k: v.to_dict() for k, v in self.by_type.items()
            }
        
        return result
