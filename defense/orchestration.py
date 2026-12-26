"""Unified, bounded, read-only application security review cycles."""
from copy import deepcopy
import json
import re
import sqlite3

from defense.application_coverage import review as application_coverage
from defense.change_threat_review import review as change_review
from defense.collection_runtime import MAX_RECORD
from defense.continuous_risk import CASE_FIELDS, compare as compare_risk, review as risk_review
from defense.discovery import require
from defense.engine import ContractError, digest, timestamp
from defense.inventory_adapters import exact, identifier

CASE_POLICY_FIELDS = ("discovery_profile", "context_policy", "telemetry_profile", "monitor_policy",
                      "asset_mappings", "control_policy")
PIN_FIELDS = (*CASE_POLICY_FIELDS, "identity_policy", "change_policy", "catalog")
CYCLE_FIELDS = ("record_type contract_version tenant_id cycle_id evaluated_at case identity_policy "
                "identity_claims change_policy change_triggers previous_case")
MAX_CONSUMED_CHANGES = 100000


def _config(config, catalog):
    exact(config, "record_type contract_version tenant_id config_id max_ingest_delay_seconds max_retained_cycles policy_digests",
          "invalid_orchestration_config")
    require(config["record_type"] == "security_orchestration_config" and config["contract_version"] == "1.0",
            "invalid_orchestration_config")
    tenant = identifier(config["tenant_id"])
    identifier(config["config_id"])
    require(type(config["max_ingest_delay_seconds"]) is int and 1 <= config["max_ingest_delay_seconds"] <= 3600
            and type(config["max_retained_cycles"]) is int and 1 <= config["max_retained_cycles"] <= 1000,
            "orchestration_config_bounds")
    exact(config["policy_digests"], " ".join(PIN_FIELDS), "invalid_orchestration_policy_pins")
    require(all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
                for v in config["policy_digests"].values())
            and config["policy_digests"]["catalog"] == digest(catalog), "orchestration_catalog_binding_mismatch")
    return tenant


def _case(config, case):
    exact(case, CASE_FIELDS, "invalid_orchestration_case")
    for field in CASE_POLICY_FIELDS:
        require(isinstance(case[field], dict) and case[field].get("tenant_id") == config["tenant_id"]
                and digest(case[field]) == config["policy_digests"][field], "orchestration_case_policy_mismatch")
    timestamp(case["evaluated_at"])


def _envelope(config, cycle):
    exact(cycle, CYCLE_FIELDS, "invalid_orchestration_cycle")
    require(cycle["record_type"] == "security_orchestration_cycle" and cycle["contract_version"] == "1.0"
            and cycle["tenant_id"] == config["tenant_id"], "orchestration_cycle_scope_mismatch")
    identifier(cycle["cycle_id"])
    timestamp(cycle["evaluated_at"])
    _case(config, cycle["case"])
    require(cycle["case"]["evaluated_at"] == cycle["evaluated_at"], "orchestration_cycle_time_mismatch")
    for field in ("identity_policy", "change_policy"):
        require(isinstance(cycle[field], dict) and cycle[field].get("tenant_id") == config["tenant_id"]
                and digest(cycle[field]) == config["policy_digests"][field], "orchestration_policy_mismatch")
    if cycle["previous_case"] is not None:
        _case(config, cycle["previous_case"])
        require(timestamp(cycle["previous_case"]["evaluated_at"]) < timestamp(cycle["evaluated_at"]),
                "orchestration_previous_not_older")


def evaluate_cycle(config, cycle, catalog):
    """Recompute and bind all stages before returning an advisory cycle report."""
    tenant = _config(config, catalog)
    _envelope(config, cycle)
    case = cycle["case"]
    cv = application_coverage(case, catalog, cycle["identity_policy"], cycle["identity_claims"])
    ch = change_review(case["bundle"], case["discovery_profile"], cycle["identity_policy"], cycle["identity_claims"],
                       case["context_policy"], case["context_claims"], cycle["change_policy"], cycle["change_triggers"],
                       cycle["evaluated_at"])
    delta = None
    if cycle["previous_case"] is None:
        risk = risk_review(case, catalog)
    else:
        comparison = compare_risk(cycle["previous_case"], case, catalog)
        risk = comparison["current_review"]
        delta = {"previous_review_digest": comparison["previous_review_digest"], "changes": comparison["changes"],
                 "closure_verified": False}
    require(all(r["tenant_id"] == tenant and r["graph_id"] == cv["graph_id"]
                and r["evaluated_at"] == cycle["evaluated_at"] for r in (cv, ch, risk))
            and ch["application_context_view_id"] == cv["application_context"]["view_id"]
            and digest(ch["threat_model"]) == cv["threat_coverage"]["threat_model_digest"]
            and risk["threat_coverage_digest"] == digest(cv["threat_coverage"]),
            "orchestration_stage_binding_mismatch")
    return {"record_type": "security_orchestration_report", "contract_version": "1.0", "mode": "advisory",
            "tenant_id": tenant, "cycle_id": cycle["cycle_id"], "evaluated_at": cycle["evaluated_at"],
            "graph_id": cv["graph_id"], "input_digest": digest(cycle), "config_digest": digest(config),
            "application_coverage": cv, "change_review": ch, "risk_review": risk, "risk_comparison": delta,
            "stage_digests": {"application_coverage": digest(cv), "change_review": digest(ch), "risk_review": digest(risk)},
            "enterprise_visibility": "not_established", "live_authorization": False}


class OrchestrationStore:
    """Transactional, config-bound local advisory reports and trigger consumption.

    Reuse collection runtime inbox reading/polling; independent administrative
    protection of the database and trusted inputs remains mandatory.
    """
    def __init__(self, path, config, catalog):
        self.config, self.catalog = deepcopy(config), deepcopy(catalog)
        self.tenant = _config(self.config, self.catalog)
        self.config_digest = digest(self.config)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS orchestration_meta(id INTEGER PRIMARY KEY CHECK(id=1), tenant TEXT NOT NULL, config_digest TEXT NOT NULL)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS orchestration_cycles(
                cycle_id TEXT PRIMARY KEY, evaluated_at TEXT UNIQUE NOT NULL,
                input_digest TEXT UNIQUE NOT NULL, report_digest TEXT NOT NULL, report_json TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS orchestration_changes(
                change_id TEXT PRIMARY KEY, cycle_id TEXT NOT NULL, record_digest TEXT NOT NULL)""")
            self.db.execute("INSERT OR IGNORE INTO orchestration_meta VALUES(1,?,?)", (self.tenant, self.config_digest))
            require(self.db.execute("SELECT tenant,config_digest FROM orchestration_meta WHERE id=1").fetchone()
                    == (self.tenant, self.config_digest), "orchestration_store_config_mismatch")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def _decode(self, row):
        try:
            value = json.loads(row[1])
            require(isinstance(value, dict) and digest(value) == row[0]
                    and value.get("config_digest") == self.config_digest
                    and value.get("tenant_id") == self.tenant, "orchestration_report_integrity_error")
        except (ValueError, RecursionError, TypeError):
            raise ContractError("orchestration_report_integrity_error") from None
        return value

    def report(self, cycle_id):
        identifier(cycle_id)
        row = self.db.execute("SELECT report_digest,report_json FROM orchestration_cycles WHERE cycle_id=?",
                              (cycle_id,)).fetchone()
        require(row is not None, "orchestration_report_missing")
        report = self._decode(row)
        require(report["cycle_id"] == cycle_id, "orchestration_report_integrity_error")
        return report

    def process(self, cycle, now):
        _envelope(self.config, cycle)
        cid, at = cycle["cycle_id"], cycle["evaluated_at"]
        clock, observed = timestamp(now), timestamp(at)
        input_hash = digest(cycle)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute("SELECT input_digest,report_digest,report_json FROM orchestration_cycles WHERE cycle_id=?",
                                  (cid,)).fetchone()
            if old:
                require(old[0] == input_hash, "orchestration_cycle_id_conflict")
                report = self._decode(old[1:])
                require(report["cycle_id"] == cid and report["input_digest"] == input_hash,
                        "orchestration_report_integrity_error")
                self.db.commit()
                return {"status": "already_processed", "cycle_id": cid, "graph_id": report["graph_id"],
                        "live_authorization": False}
            require(0 <= (clock - observed).total_seconds() <= self.config["max_ingest_delay_seconds"],
                    "orchestration_cycle_stale_or_future")
            latest, count = self.db.execute("SELECT MAX(evaluated_at),COUNT(*) FROM orchestration_cycles").fetchone()
            require(latest is None or at > latest, "orchestration_cycle_out_of_order")
            require(count < self.config["max_retained_cycles"], "orchestration_capacity_reached")
            report = evaluate_cycle(self.config, cycle, self.catalog)
            changes = report["change_review"]["change_reviews"]
            consumed = self.db.execute("SELECT COUNT(*) FROM orchestration_changes").fetchone()[0]
            require(consumed + len(changes) <= MAX_CONSUMED_CHANGES, "orchestration_change_capacity")
            for change in changes:
                require(self.db.execute("SELECT 1 FROM orchestration_changes WHERE change_id=?",
                                        (change["change_id"],)).fetchone() is None, "orchestration_change_replayed")
            encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            require(len(encoded.encode("utf-8")) <= MAX_RECORD, "orchestration_report_limit")
            self.db.execute("INSERT INTO orchestration_cycles VALUES(?,?,?,?,?)",
                            (cid, at, input_hash, digest(report), encoded))
            self.db.executemany("INSERT INTO orchestration_changes VALUES(?,?,?)",
                                [(c["change_id"], cid, c["record_digest"]) for c in changes])
            self.db.commit()
            return {"status": "processed", "cycle_id": cid, "graph_id": report["graph_id"],
                    "application_count": len(report["application_coverage"]["applications"]),
                    "change_review_count": len(changes), "risk_review_count": len(report["risk_review"]["review_rows"]),
                    "live_authorization": False}
        except Exception:
            self.db.rollback()
            raise
