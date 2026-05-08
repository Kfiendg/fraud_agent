"""Generate deterministic Day 1 mock data and fixtures."""

from __future__ import annotations

import json
import random
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from textwrap import dedent


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
POLICIES_DIR = DATA_DIR / "policies"
TESTS_DIR = ROOT / "tests"
FIXTURES_DIR = TESTS_DIR / "fixtures"
DEMO_DIR = ROOT / "demo"
SRC_DIR = ROOT / "src"
SCRIPTS_DIR = ROOT / "scripts"
DB_PATH = DATA_DIR / "transactions.db"
BASE_TIME = datetime(2026, 4, 30, 3, 15, 22, tzinfo=timezone.utc)
RNG = random.Random(20260508)


@dataclass(frozen=True)
class CasePayload:
    case_id: str
    case_type: str
    raw_input: dict

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "case_type": self.case_type,
            "raw_input": self.raw_input,
        }


def ensure_directories() -> None:
    for path in (
        DATA_DIR,
        POLICIES_DIR,
        TESTS_DIR,
        FIXTURES_DIR,
        DEMO_DIR,
        SRC_DIR,
        SCRIPTS_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)


def isoformat_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def write_text(path: Path, content: str) -> None:
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def build_policy_files() -> dict[str, str]:
    return {
        "new_account_high_value.md": dedent(
            """
            # Policy R-007: New Account High-Value Transaction

            **Rule ID**: R-007
            **Risk Weight**: 0.35
            **Trigger Conditions**:
            - Account age < 7 days
            - Single transaction amount_usd > 1000
            - OR cumulative 24h volume > 3000

            **Rationale**:
            Newly opened accounts are frequently used in synthetic identity and
            mule-account schemes. Attackers front-load high-value payments or
            crypto purchases before downstream controls can accumulate a stable
            behavioral baseline. Cross-border usage in the first week is not
            automatically fraudulent, but it materially increases uncertainty
            because device, geo, and funding signals have had little time to
            stabilize.

            **Investigation Notes**:
            Analysts should look for supporting signals such as device sharing,
            IP-country mismatch, prior funding velocity, and similarity to
            confirmed fraud cases. This rule is strongest when the merchant is a
            high-risk category such as crypto exchange, gift cards, or
            cross-border wallet top-up.

            **Recommended Action**:
            - Risk score 0.5-0.7: trigger MFA challenge
            - Risk score > 0.7: hold transaction for manual review
            - Never auto-decline at this rule alone; combine with 2 or more
              independent signals before escalating to confirmed fraud
            """
        ).strip(),
        "device_sharing.md": dedent(
            """
            # Policy R-014: Shared Device and Device Farm Pattern

            **Rule ID**: R-014
            **Risk Weight**: 0.40
            **Trigger Conditions**:
            - Same device_id linked to more than 5 user_ids within 14 days
            - Shared device used by newly created accounts
            - Emulator, rooted, or reset-prone device indicators

            **Rationale**:
            Fraud rings often recycle a small number of devices across many
            freshly created accounts. The absolute number of accounts matters,
            but the surrounding context matters more: clustered creation dates,
            repeated merchant categories, and repeated cross-border access raise
            confidence that the shared device is part of organized abuse rather
            than a family or shared-office environment.

            **Investigation Notes**:
            Analysts should compare the shared account count with account age,
            IP distribution, and downstream transaction patterns. Emulator flags
            increase risk because they suggest automation or anti-fingerprint
            evasion. Legitimate shared devices do exist, so this rule should be
            cross-validated with transaction or geo evidence.

            **Recommended Action**:
            - Risk score 0.4-0.6: add friction or step-up challenge
            - Risk score > 0.6 with corroborating signals: hold for manual review
            - If the device is shared but historical outcomes are mostly clean,
              downgrade confidence and require human review
            """
        ).strip(),
        "geo_mismatch.md": dedent(
            """
            # Policy R-021: Cross-Border Geo Mismatch

            **Rule ID**: R-021
            **Risk Weight**: 0.20
            **Trigger Conditions**:
            - IP country differs from registered_country
            - IP associated with high-risk VPN or proxy infrastructure
            - Blacklist hit on the source network

            **Rationale**:
            Geo mismatch by itself is a weak signal because travel, roaming, and
            cloud-routed mobile traffic are common. However, when the mismatch
            occurs on a new account, near account creation, or together with a
            risky device profile, it becomes a useful corroborating signal.

            **Investigation Notes**:
            Check whether the mismatch is explainable by known user behavior. A
            mismatch into a region already overrepresented in confirmed fraud
            cases should increase scrutiny. Blacklisted or anonymized IPs should
            be treated as higher risk than ordinary international travel.

            **Recommended Action**:
            - Geo mismatch alone: collect more evidence before action
            - Geo mismatch + blacklist/VPN: raise severity and request review
            - Geo mismatch + new account + risky device: prioritize manual review
            """
        ).strip(),
        "velocity_attack.md": dedent(
            """
            # Policy R-033: Rapid Transaction Velocity Attack

            **Rule ID**: R-033
            **Risk Weight**: 0.45
            **Trigger Conditions**:
            - 10 or more transactions in 24 hours for a normally low-volume user
            - Repeated attempts in the same merchant category
            - Burst behavior combined with device or IP anomalies

            **Rationale**:
            Velocity attacks are common in gift-card abuse, testing stolen
            credentials, and scripted cash-out attempts. The burst pattern is
            often more important than the individual amounts because attackers
            try to maximize throughput before controls react. This rule is
            especially sensitive when the user previously showed stable, low
            frequency behavior.

            **Investigation Notes**:
            Compare current activity with historical norms, look for repeated
            merchant categories, and inspect whether attempts cluster around a
            single device or IP. If the burst pattern is corroborated by policy
            retrieval and similar past cases, the investigation can usually
            justify a high-risk recommendation.

            **Recommended Action**:
            - Moderate burst: challenge and monitor
            - Severe burst or scripted pattern: hold for manual review
            - If evidence is incomplete, require a verifier-driven follow-up
            """
        ).strip(),
    }


def build_sop() -> dict:
    return {
        "transaction_alert": {
            "investigation_steps": [
                "Check transaction history for velocity patterns",
                "Check device intelligence for sharing or emulator signals",
                "Check IP and geo consistency for VPN, proxy, or blacklist hits",
                "Retrieve similar past cases by signal pattern",
                "Retrieve relevant policy rules",
            ],
            "minimum_evidence_for_high_risk": 3,
            "auto_action_allowed": False,
            "human_review_threshold": 0.6,
        }
    }


def build_fixture_payloads() -> list[CasePayload]:
    return [
        CasePayload(
            case_id="C-001",
            case_type="transaction_alert",
            raw_input={
                "case_id": "C-001",
                "case_type": "transaction_alert",
                "alert_reason": "high_value_new_account",
                "user": {
                    "user_id": "U-883421",
                    "email_hash": "a3f8b2c1e4f6",
                    "registered_country": "Singapore",
                    "account_age_days": 3,
                },
                "transaction": {
                    "txn_id": "T-99281",
                    "amount_usd": 4850.0,
                    "merchant": "Crypto Exchange XYZ",
                    "merchant_category": "crypto_high_risk",
                    "timestamp": isoformat_utc(BASE_TIME),
                },
                "device": {
                    "device_id": "D-7782A",
                    "ip": "103.27.108.45",
                    "ip_country": "Indonesia",
                },
            },
        ),
        CasePayload(
            case_id="C-002",
            case_type="transaction_alert",
            raw_input={
                "case_id": "C-002",
                "case_type": "transaction_alert",
                "alert_reason": "shared_device_farm",
                "user": {
                    "user_id": "U-440018",
                    "email_hash": "dc92107fa431",
                    "registered_country": "Singapore",
                    "account_age_days": 12,
                },
                "transaction": {
                    "txn_id": "T-44018",
                    "amount_usd": 920.0,
                    "merchant": "Gift Card World",
                    "merchant_category": "gift_cards",
                    "timestamp": isoformat_utc(BASE_TIME - timedelta(hours=6)),
                },
                "device": {
                    "device_id": "D-FARM-001",
                    "ip": "118.137.22.8",
                    "ip_country": "Indonesia",
                },
            },
        ),
        CasePayload(
            case_id="C-003",
            case_type="transaction_alert",
            raw_input={
                "case_id": "C-003",
                "case_type": "transaction_alert",
                "alert_reason": "large_transaction_existing_user",
                "user": {
                    "user_id": "U-120045",
                    "email_hash": "9ab4f61355ce",
                    "registered_country": "Singapore",
                    "account_age_days": 540,
                },
                "transaction": {
                    "txn_id": "T-30045",
                    "amount_usd": 2200.0,
                    "merchant": "Pacific Air",
                    "merchant_category": "travel",
                    "timestamp": isoformat_utc(BASE_TIME - timedelta(days=1, hours=2)),
                },
                "device": {
                    "device_id": "D-LEGIT-009",
                    "ip": "203.116.45.12",
                    "ip_country": "Singapore",
                },
            },
        ),
        CasePayload(
            case_id="C-004",
            case_type="transaction_alert",
            raw_input={
                "case_id": "C-004",
                "case_type": "transaction_alert",
                "alert_reason": "needs_additional_evidence",
                "user": {
                    "user_id": "U-771099",
                    "email_hash": "0db42f8a3d21",
                    "registered_country": "Singapore",
                    "account_age_days": 14,
                },
                "transaction": {
                    "txn_id": "T-71099",
                    "amount_usd": 1350.0,
                    "merchant": "Marketplace Hub",
                    "merchant_category": "ecommerce",
                    "timestamp": isoformat_utc(BASE_TIME - timedelta(hours=18)),
                },
                "device": {
                    "device_id": "D-AMB-004",
                    "ip": "8.8.8.8",
                    "ip_country": "United States",
                },
            },
        ),
        CasePayload(
            case_id="C-005",
            case_type="transaction_alert",
            raw_input={
                "case_id": "C-005",
                "case_type": "transaction_alert",
                "alert_reason": "velocity_attack",
                "user": {
                    "user_id": "U-551220",
                    "email_hash": "83ae0a4d19c0",
                    "registered_country": "Philippines",
                    "account_age_days": 45,
                },
                "transaction": {
                    "txn_id": "T-51220",
                    "amount_usd": 280.0,
                    "merchant": "Recharge Express",
                    "merchant_category": "gift_cards",
                    "timestamp": isoformat_utc(BASE_TIME - timedelta(hours=1)),
                },
                "device": {
                    "device_id": "D-VEL-002",
                    "ip": "45.95.234.11",
                    "ip_country": "Russia",
                },
            },
        ),
    ]


def build_user_profiles(fixtures: list[CasePayload]) -> dict[str, dict]:
    profiles: dict[str, dict] = {}
    for payload in fixtures:
        user = payload.raw_input["user"]
        profiles[user["user_id"]] = {
            "registered_country": user["registered_country"],
            "account_age_days": user["account_age_days"],
        }

    countries = ["Singapore", "Philippines", "Malaysia", "Indonesia", "Thailand"]
    while len(profiles) < 100:
        next_index = len(profiles) + 1
        user_id = f"U-{900000 + next_index}"
        profiles[user_id] = {
            "registered_country": countries[next_index % len(countries)],
            "account_age_days": RNG.randint(5, 720),
        }
    return profiles


def build_device_assignments(extra_user_ids: list[str]) -> dict[str, list[str]]:
    assignments = {
        "D-7782A": ["U-883421"] + extra_user_ids[0:7],
        "D-FARM-001": ["U-440018"] + extra_user_ids[7:14],
        "D-FARM-002": extra_user_ids[14:20],
        "D-FARM-003": extra_user_ids[20:26],
        "D-FARM-004": extra_user_ids[26:32],
        "D-FARM-005": extra_user_ids[32:38],
        "D-LEGIT-009": ["U-120045"],
        "D-AMB-004": ["U-771099", extra_user_ids[38]],
        "D-VEL-002": ["U-551220"],
    }

    remaining_users = extra_user_ids[39:]
    unique_devices = [f"D-LEGIT-{i:03d}" for i in range(1, 20) if i != 9]
    unique_devices.extend(["D-SPARE-001", "D-SPARE-002", "D-SPARE-003", "D-SPARE-004"])

    for index, user_id in enumerate(remaining_users):
        device_id = unique_devices[index % len(unique_devices)]
        assignments.setdefault(device_id, []).append(user_id)
    return assignments


def build_device_ips() -> dict[str, str]:
    return {
        "D-7782A": "103.27.108.45",
        "D-FARM-001": "118.137.22.8",
        "D-FARM-002": "118.137.22.8",
        "D-FARM-003": "103.27.108.45",
        "D-FARM-004": "45.95.234.11",
        "D-FARM-005": "118.137.22.8",
        "D-LEGIT-009": "203.116.45.12",
        "D-AMB-004": "8.8.8.8",
        "D-VEL-002": "45.95.234.11",
    }


def setup_database() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS transactions")
    cur.execute("DROP TABLE IF EXISTS device_events")
    cur.execute(
        """
        CREATE TABLE transactions (
            txn_id TEXT PRIMARY KEY,
            user_id TEXT,
            amount_usd REAL,
            merchant TEXT,
            merchant_category TEXT,
            timestamp TEXT,
            status TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE device_events (
            event_id TEXT PRIMARY KEY,
            device_id TEXT,
            user_id TEXT,
            event_type TEXT,
            timestamp TEXT,
            ip TEXT
        )
        """
    )
    conn.commit()
    return conn


def insert_device_events(
    conn: sqlite3.Connection,
    assignments: dict[str, list[str]],
    profiles: dict[str, dict],
) -> None:
    cur = conn.cursor()
    device_ips = build_device_ips()
    rows: list[tuple] = []
    counter = 1

    for device_id, user_ids in sorted(assignments.items()):
        for offset, user_id in enumerate(user_ids):
            account_age_days = profiles[user_id]["account_age_days"]
            signup_time = BASE_TIME - timedelta(days=max(account_age_days, 1))
            login_time = BASE_TIME - timedelta(days=max(account_age_days // 2, 1), hours=offset % 5)
            txn_time = BASE_TIME - timedelta(hours=(offset % 6) + 1)
            ip = device_ips.get(device_id, "203.116.45.12")

            for event_type, timestamp in (
                ("signup", signup_time),
                ("login", login_time),
                ("transaction", txn_time),
            ):
                rows.append(
                    (
                        f"E-{counter:06d}",
                        device_id,
                        user_id,
                        event_type,
                        isoformat_utc(timestamp),
                        ip,
                    )
                )
                counter += 1

    cur.executemany(
        """
        INSERT INTO device_events (
            event_id, device_id, user_id, event_type, timestamp, ip
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()


def insert_transactions(
    conn: sqlite3.Connection,
    fixtures: list[CasePayload],
    profiles: dict[str, dict],
) -> None:
    cur = conn.cursor()
    rows: list[tuple] = []
    counter = 1

    def add_txn(
        txn_id: str,
        user_id: str,
        amount_usd: float,
        merchant: str,
        category: str,
        timestamp: datetime,
        status: str = "completed",
    ) -> None:
        rows.append(
            (
                txn_id,
                user_id,
                float(amount_usd),
                merchant,
                category,
                isoformat_utc(timestamp),
                status,
            )
        )

    add_txn("T-99281", "U-883421", 4850.0, "Crypto Exchange XYZ", "crypto_high_risk", BASE_TIME)
    add_txn("T-99280", "U-883421", 120.0, "FoodFast", "food_delivery", BASE_TIME - timedelta(days=1))
    add_txn("T-99279", "U-883421", 45.0, "RideNow", "transport", BASE_TIME - timedelta(days=2, hours=2))

    add_txn("T-44018", "U-440018", 920.0, "Gift Card World", "gift_cards", BASE_TIME - timedelta(hours=6))
    add_txn("T-44017", "U-440018", 640.0, "Gift Card World", "gift_cards", BASE_TIME - timedelta(days=2))
    add_txn("T-44016", "U-440018", 210.0, "Mobile Topup", "wallet_topup", BASE_TIME - timedelta(days=3))

    add_txn("T-30045", "U-120045", 2200.0, "Pacific Air", "travel", BASE_TIME - timedelta(days=1, hours=2))
    for i in range(1, 15):
        add_txn(
            f"T-30045-H{i:02d}",
            "U-120045",
            90.0 + i * 7,
            "Everyday Market",
            "groceries",
            BASE_TIME - timedelta(days=7 + i),
        )

    add_txn("T-71099", "U-771099", 1350.0, "Marketplace Hub", "ecommerce", BASE_TIME - timedelta(hours=18))
    add_txn("T-71098", "U-771099", 180.0, "Cafe Point", "dining", BASE_TIME - timedelta(days=6))
    add_txn("T-71097", "U-771099", 220.0, "Home Goods", "retail", BASE_TIME - timedelta(days=10))

    add_txn("T-51220", "U-551220", 280.0, "Recharge Express", "gift_cards", BASE_TIME - timedelta(hours=1))
    for i in range(1, 20):
        add_txn(
            f"T-51220-V{i:02d}",
            "U-551220",
            140.0 + (i % 5) * 20,
            "Recharge Express",
            "gift_cards",
            BASE_TIME - timedelta(hours=i),
        )

    merchants = [
        ("Northwind Travel", "travel"),
        ("Digital Vault", "subscriptions"),
        ("Metro Mart", "groceries"),
        ("Arcade Cloud", "gaming"),
        ("Global Gadgets", "electronics"),
        ("Wallet Hub", "wallet_topup"),
    ]
    controlled_users = {payload.raw_input["user"]["user_id"] for payload in fixtures}
    for user_id, profile in sorted(profiles.items()):
        if user_id in controlled_users:
            continue
        txn_count = RNG.randint(5, 15)
        age_days = max(profile["account_age_days"], 10)
        for _ in range(txn_count):
            merchant, category = merchants[RNG.randrange(len(merchants))]
            amount = round(RNG.uniform(18.0, 1400.0), 2)
            timestamp = BASE_TIME - timedelta(days=RNG.randint(1, min(age_days, 90)), hours=RNG.randint(0, 23))
            status = RNG.choice(["completed", "completed", "completed", "declined", "reversed"])
            add_txn(
                f"T-{counter + 600000}",
                user_id,
                amount,
                merchant,
                category,
                timestamp,
                status,
            )
            counter += 1

    cur.executemany(
        """
        INSERT INTO transactions (
            txn_id, user_id, amount_usd, merchant, merchant_category, timestamp, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()


def build_past_cases() -> list[dict]:
    cases = [
        {
            "case_id": "HIST-2025-1102",
            "fraud_type": "synthetic_identity",
            "country": "Singapore",
            "summary": "3-day-old account attempted a $5K crypto purchase from an Indonesian IP. Device was shared with 8 other accounts created the same week.",
            "evidence": ["new_account", "geo_mismatch", "device_farm"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Pattern aligned with mule onboarding. Shared emulator-backed device and cross-border crypto cash-out.",
        },
        {
            "case_id": "HIST-2025-1133",
            "fraud_type": "synthetic_identity",
            "country": "Singapore",
            "summary": "Fresh Singapore account made an oversized crypto payment within 48 hours of signup using a device already linked to 6 users.",
            "evidence": ["new_account", "crypto_high_risk", "shared_device"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "High-value first-week payment with no normal baseline. Escalated after policy R-007 and similar-case retrieval.",
        },
        {
            "case_id": "HIST-2025-1188",
            "fraud_type": "device_farm",
            "country": "Indonesia",
            "summary": "Gift-card spend from a device tied to 9 accounts over 10 days. Several accounts were only 1 to 2 weeks old.",
            "evidence": ["device_farm", "gift_cards", "cross_border_usage"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Entity-linkage signal was the decisive indicator. Similar merchant concentration across accounts.",
        },
        {
            "case_id": "HIST-2025-1211",
            "fraud_type": "device_farm",
            "country": "Singapore",
            "summary": "Shared Android emulator used by 7 users to buy gift cards and wallet top-ups with moderate amounts intended to avoid single-limit triggers.",
            "evidence": ["shared_device", "emulator", "merchant_concentration"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Manual review found the ring rotated through the same IP pool. Device-sharing rule carried high weight.",
        },
        {
            "case_id": "HIST-2025-1275",
            "fraud_type": "false_positive",
            "country": "Singapore",
            "summary": "Long-tenured user booked an expensive family trip from the home country using a stable device and ordinary travel merchant.",
            "evidence": ["large_amount", "stable_device", "domestic_ip"],
            "verdict": "cleared",
            "analyst_notes": "Amount was high but consistent with prior travel behavior. No device or geo anomalies.",
        },
        {
            "case_id": "HIST-2025-1299",
            "fraud_type": "insufficient_evidence",
            "country": "Singapore",
            "summary": "Mid-aged account showed one moderate e-commerce payment from an unexpected country but lacked supporting device or velocity signals.",
            "evidence": ["geo_mismatch"],
            "verdict": "needs_review",
            "analyst_notes": "Analyst requested additional transaction-history and device checks before concluding.",
        },
        {
            "case_id": "HIST-2025-1310",
            "fraud_type": "velocity_attack",
            "country": "Philippines",
            "summary": "Customer account generated 18 gift-card purchases in 20 hours from a blacklisted VPN endpoint.",
            "evidence": ["velocity_24h", "blacklisted_ip", "gift_cards"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Burst pattern and repeated merchant category made the case straightforward despite mid-life account age.",
        },
        {
            "case_id": "HIST-2025-1318",
            "fraud_type": "velocity_attack",
            "country": "Philippines",
            "summary": "Twenty-two wallet top-ups were attempted overnight after weeks of otherwise normal low-frequency activity.",
            "evidence": ["velocity_attack", "behavior_shift", "high_risk_ip"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "The contrast with historical baseline was the strongest signal. Device remained stable but the IP was hostile.",
        },
        {
            "case_id": "HIST-2025-1344",
            "fraud_type": "synthetic_identity",
            "country": "Malaysia",
            "summary": "New wallet account attempted a crypto purchase from an Indonesian IP and was linked to a shared emulator fingerprint.",
            "evidence": ["new_account", "shared_device", "geo_mismatch"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Cross-border first-payment risk matched prior synthetic-identity investigations.",
        },
        {
            "case_id": "HIST-2025-1391",
            "fraud_type": "device_farm",
            "country": "Indonesia",
            "summary": "Seven related accounts used one device to purchase digital goods with slightly varied amounts intended to look organic.",
            "evidence": ["shared_device", "digital_goods", "pattern_repeat"],
            "verdict": "confirmed_fraud",
            "analyst_notes": "Shared-device signal plus repeated merchant profile justified escalation.",
        },
    ]

    countries = ["Singapore", "Philippines", "Malaysia", "Indonesia", "Thailand"]
    fraud_types = ["synthetic_identity", "device_farm", "velocity_attack", "account_takeover"]
    evidence_pool = [
        "new_account",
        "geo_mismatch",
        "shared_device",
        "blacklisted_ip",
        "velocity_24h",
        "merchant_concentration",
        "emulator",
        "crypto_high_risk",
    ]
    while len(cases) < 30:
        index = len(cases) + 1
        fraud_type = fraud_types[index % len(fraud_types)]
        country = countries[index % len(countries)]
        evidence = RNG.sample(evidence_pool, k=3)
        cases.append(
            {
                "case_id": f"HIST-2025-{1400 + index}",
                "fraud_type": fraud_type,
                "country": country,
                "summary": f"Synthetic case {index} captured a mix of {', '.join(evidence)} signals during review.",
                "evidence": evidence,
                "verdict": "confirmed_fraud" if index % 4 else "needs_review",
                "analyst_notes": "Generated historical case used to support Day 1 retrieval demos and metadata filtering.",
            }
        )
    return cases


def write_fixture_files(fixtures: list[CasePayload]) -> None:
    payloads = [payload.to_dict() for payload in fixtures]
    write_json(FIXTURES_DIR / "sample_cases.json", payloads)
    for payload in fixtures:
        filename = f"case_{payload.case_id.split('-')[1].lower()}.json"
        write_json(FIXTURES_DIR / filename, payload.to_dict())


def main() -> None:
    ensure_directories()

    for filename, content in build_policy_files().items():
        write_text(POLICIES_DIR / filename, content)

    write_json(DATA_DIR / "sop.json", build_sop())
    write_json(DATA_DIR / "past_cases.json", build_past_cases())

    fixtures = build_fixture_payloads()
    write_fixture_files(fixtures)

    profiles = build_user_profiles(fixtures)
    fixture_user_ids = {payload.raw_input["user"]["user_id"] for payload in fixtures}
    extra_user_ids = [user_id for user_id in profiles if user_id not in fixture_user_ids]
    assignments = build_device_assignments(extra_user_ids)

    conn = setup_database()
    try:
        insert_device_events(conn, assignments, profiles)
        insert_transactions(conn, fixtures, profiles)
    finally:
        conn.close()

    print(f"Seed data written to {DATA_DIR}")
    print(f"SQLite database: {DB_PATH}")
    print(f"Fixtures: {FIXTURES_DIR}")


if __name__ == "__main__":
    main()
