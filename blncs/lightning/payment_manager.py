"""
Lightning Payment Manager
実用的な支払い管理機能
"""

import json
import logging
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class PaymentRecord:
    """支払い記録"""

    payment_hash: str
    payment_request: str
    amount: int
    status: str  # 'pending', 'succeeded', 'failed'
    type: str  # 'invoice', 'payment'
    memo: str = ""
    fees: int = 0
    created_at: float = 0
    settled_at: Optional[float] = None

    def __post_init__(self):
        if self.created_at == 0:
            self.created_at = time.time()


def _validate_payment_numeric_fields(payment: PaymentRecord) -> None:
    for field in ("amount", "fees"):
        value = getattr(payment, field)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"payment {field} must be an integer, got {value!r}")


class PaymentManager:
    """支払い管理システム"""

    def __init__(self, data_dir: str = "data"):
        self.data_dir = data_dir
        self.payments: Dict[str, PaymentRecord] = {}
        self.dropped_entry_count = 0
        self.load_payments()

    def load_payments(self) -> int:
        """支払い履歴読み込み"""
        dropped_count = 0
        try:
            import os

            payments_file = os.path.join(self.data_dir, "payments.json")
            if os.path.exists(payments_file):
                with open(payments_file, "r") as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("payment state must be a JSON object")
                for payment_hash, payment_data in data.items():
                    try:
                        payment = PaymentRecord(**payment_data)
                        _validate_payment_numeric_fields(payment)
                        self.payments[payment_hash] = payment
                    except Exception as entry_error:
                        dropped_count += 1
                        logger.warning(
                            "Skipping invalid payment entry %s: %s",
                            payment_hash,
                            entry_error,
                        )
                logger.info(f"Loaded {len(self.payments)} payments")
                if dropped_count:
                    logger.warning(
                        "Dropped %d invalid payment entries while loading state",
                        dropped_count,
                    )
        except Exception as e:
            logger.error(f"Failed to load payments: {e}")
        self.dropped_entry_count = dropped_count
        return dropped_count

    def save_payments(self):
        """支払い履歴保存"""
        data = {hash: asdict(payment) for hash, payment in self.payments.items()}
        payments_file = Path(self.data_dir) / "payments.json"
        parent = payments_file.parent
        tmp_path = None
        try:
            parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w",
                dir=str(parent),
                prefix=f".{payments_file.name}.",
                suffix=".tmp",
                delete=False,
            ) as f:
                tmp_path = Path(f.name)
                json.dump(data, f, indent=2)
            tmp_path.replace(payments_file)
        except Exception as e:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    logger.warning(
                        "Failed to remove temporary payment storage file %s: %s",
                        tmp_path,
                        cleanup_error,
                    )
            logger.error(f"Failed to save payments: {e}")

    def add_payment(self, payment: PaymentRecord):
        """支払い記録追加"""
        _validate_payment_numeric_fields(payment)
        self.payments[payment.payment_hash] = payment
        self.save_payments()
        logger.info(f"Added payment: {payment.payment_hash[:8]}...")

    def get_payment(self, payment_hash: str) -> Optional[PaymentRecord]:
        """支払い記録取得"""
        return self.payments.get(payment_hash)

    def list_payments(
        self, limit: int = 100, payment_type: Optional[str] = None
    ) -> List[PaymentRecord]:
        """支払い一覧取得"""
        payments = list(self.payments.values())

        if payment_type:
            payments = [p for p in payments if p.type == payment_type]

        # Sort by created_at descending
        payments.sort(key=lambda x: x.created_at, reverse=True)

        return payments[:limit]

    def get_payment_stats(self) -> Dict[str, Any]:
        """支払い統計取得"""
        total_count = len(self.payments)
        invoices = [p for p in self.payments.values() if p.type == "invoice"]
        payments = [p for p in self.payments.values() if p.type == "payment"]

        succeeded_payments = [p for p in payments if p.status == "succeeded"]
        total_sent = sum(p.amount for p in succeeded_payments)
        total_fees = sum(p.fees for p in succeeded_payments)

        succeeded_invoices = [p for p in invoices if p.status == "succeeded"]
        total_received = sum(p.amount for p in succeeded_invoices)

        return {
            "total_payments": total_count,
            "total_invoices": len(invoices),
            "total_sent": len(payments),
            "total_sent_amount": total_sent,
            "total_received_amount": total_received,
            "total_fees_paid": total_fees,
            "success_rate": len(succeeded_payments) / len(payments) if payments else 0,
        }

    def search_payments(self, query: str) -> List[PaymentRecord]:
        """支払い検索"""
        results = []
        query_lower = query.lower()

        for payment in self.payments.values():
            if (
                query_lower in payment.memo.lower()
                or query_lower in payment.payment_hash.lower()
                or query_lower in payment.payment_request.lower()
            ):
                results.append(payment)

        return sorted(results, key=lambda x: x.created_at, reverse=True)


# Global instance
_payment_manager = None


def get_payment_manager() -> PaymentManager:
    """Get global payment manager instance"""
    global _payment_manager
    if _payment_manager is None:
        _payment_manager = PaymentManager()
    return _payment_manager
