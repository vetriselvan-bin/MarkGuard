import streamlit as st
import sqlite3
import re
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path(__file__).parent
DB_PATH = APP_DIR / "maskguard_demo.db"
AUDIT_PATH = APP_DIR / "audit_logs.jsonl"
DEMO_HASH_KEY = b"maskguard-demo-key-change-before-production"

st.set_page_config(page_title="MaskGuard | Smart Data Masking", page_icon="🛡️", layout="wide")

ROLES = ["Customer Support", "Analyst", "Auditor", "Database Admin"]
POLICIES = {
    "Customer Support": {
        "phone": "partial", "aadhaar": "partial", "pan": "partial",
        "card": "partial", "account": "partial", "balance": "show",
        "transaction_amount": "show", "email": "partial", "customer_name": "show",
    },
    "Analyst": {
        "phone": "redact", "aadhaar": "redact", "pan": "redact",
        "card": "redact", "account": "redact", "balance": "show",
        "transaction_amount": "show", "email": "redact", "customer_name": "show",
    },
    "Auditor": {
        "phone": "redact", "aadhaar": "hash", "pan": "hash",
        "card": "redact", "account": "hash", "balance": "show",
        "transaction_amount": "show", "email": "redact", "customer_name": "show",
    },
    "Database Admin": {
        "phone": "redact", "aadhaar": "redact", "pan": "redact",
        "card": "redact", "account": "redact", "balance": "redact",
        "transaction_amount": "show", "email": "redact", "customer_name": "show",
    },
}

COLUMN_RULES = {
    "phone": "PII_HIGH", "mobile": "PII_HIGH", "aadhaar": "PII_HIGH",
    "aadhar": "PII_HIGH", "pan": "PII_HIGH", "email": "PII_HIGH",
    "card": "PII_HIGH", "account": "PII_HIGH",
    "balance": "FINANCIAL_CONFIDENTIAL", "amount": "FINANCIAL_CONFIDENTIAL",
    "salary": "FINANCIAL_CONFIDENTIAL", "credit_limit": "FINANCIAL_CONFIDENTIAL",
}
VALUE_PATTERNS = [
    ("PII_HIGH", re.compile(r"^[6-9]\d{9}$")),
    ("PII_HIGH", re.compile(r"^\d{12}$")),
    ("PII_HIGH", re.compile(r"^[A-Z]{5}\d{4}[A-Z]$")),
    ("PII_HIGH", re.compile(r"^[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}$")),
    ("FINANCIAL_CONFIDENTIAL", re.compile(r"^\d+(\.\d{1,2})?$")),
]

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS customers (
      customer_id INTEGER PRIMARY KEY, customer_name TEXT, phone TEXT,
      email TEXT, aadhaar TEXT, pan TEXT, account_number TEXT, balance REAL
    );
    CREATE TABLE IF NOT EXISTS transactions (
      transaction_id INTEGER PRIMARY KEY, customer_id INTEGER,
      transaction_date TEXT, transaction_amount REAL, transaction_type TEXT,
      FOREIGN KEY(customer_id) REFERENCES customers(customer_id)
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      log_id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, user_role TEXT,
      action TEXT, query_text TEXT, sensitive_fields TEXT, masking_methods TEXT, status TEXT
    );
    """)
    count = cur.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    if count == 0:
        customers = [
            (101,"Rahul Kumar","9876543210","rahul.demo@example.com","123456789012","ABCDE1234F","4111222233334444",85000.00),
            (102,"Priya Sharma","9123456780","priya.demo@example.com","234567890123","FGHIJ5678K","5222333344445555",125000.00),
            (103,"Arun Raj","9988776655","arun.demo@example.com","345678901234","KLMNO9012P","6333444455556666",42000.00),
            (104,"Meena Devi","8765432109","meena.demo@example.com","456789012345","PQRST3456U","7444555566667777",97500.00),
        ]
        cur.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?)", customers)
        tx = [
            (1,101,"2026-11-01",2500.00,"UPI"), (2,101,"2026-11-03",12000.00,"NEFT"),
            (3,102,"2026-11-04",4500.00,"UPI"), (4,103,"2026-11-05",7000.00,"ATM"),
            (5,104,"2026-11-06",18000.00,"NEFT")
        ]
        cur.executemany("INSERT INTO transactions VALUES (?,?,?,?,?)", tx)
    conn.commit()
    conn.close()

def detect_column(col_name, sample_values):
    name = col_name.lower()
    for key, tag in COLUMN_RULES.items():
        if key in name:
            return tag, f"Column name contains '{key}'"
    for value in sample_values:
        if value is None:
            continue
        s = str(value).strip()
        for tag, pattern in VALUE_PATTERNS:
            if pattern.match(s):
                # Avoid classifying every numeric field as personal data; only financial by context.
                if tag == "FINANCIAL_CONFIDENTIAL" and not any(k in name for k in ("balance","amount","salary","limit")):
                    continue
                return tag, "Sample value matched a configured pattern"
    return "NOT_TAGGED", "No configured rule matched"

def scan_schema():
    conn = get_conn()
    tables = [r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'audit_logs'")]
    rows = []
    for table in tables:
        cols = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
        for col in cols:
            cname = col["name"]
            samples = [r[0] for r in conn.execute(f'SELECT "{cname}" FROM "{table}" LIMIT 20').fetchall()]
            tag, reason = detect_column(cname, samples)
            rows.append({"table": table, "column": cname, "type": col["type"], "tag": tag, "reason": reason})
    conn.close()
    return rows

def mask_value(value, method):
    if value is None or method == "show":
        return value
    s = str(value)
    if method == "redact":
        return "MASKED"
    if method == "hash":
        digest = hmac.new(DEMO_HASH_KEY, s.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"HASH:{digest}"
    if method == "partial":
        if len(s) <= 4:
            return "X" * len(s)
        keep = 2 if len(s) <= 10 else 4
        return s[:keep] + ("X" * (len(s)-keep-keep)) + s[-keep:]
    return "MASKED"

def policy_for_column(col):
    name = col.lower()
    for key, method in POLICIES[st.session_state.role].items():
        if key in name:
            return method
    return "show"

def write_audit(role, query, fields, methods, status):
    timestamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    conn = get_conn()
    conn.execute(
        "INSERT INTO audit_logs(timestamp,user_role,action,query_text,sensitive_fields,masking_methods,status) VALUES (?,?,?,?,?,?,?)",
        (timestamp, role, "SELECT query", query[:500], json.dumps(fields), json.dumps(methods), status)
    )
    conn.commit()
    conn.close()

def run_safe_select(query):
    q = query.strip()
    if not q.lower().startswith("select") or ";" in q.rstrip(";"):
        raise ValueError("Demo mode accepts one SELECT query only. INSERT/UPDATE/DELETE and multiple statements are blocked.")
    conn = get_conn()
    try:
        cur = conn.execute(q)
        names = [d[0] for d in cur.description or []]
        records = [dict(row) for row in cur.fetchall()]
        return names, records
    finally:
        conn.close()

init_db()
if "role" not in st.session_state:
    st.session_state.role = "Customer Support"

st.markdown("""
<style>
.block-container {padding-top: 1.3rem; padding-bottom: 2rem;}
.hero {padding: 1.2rem 1.4rem; border-radius: 16px; background: linear-gradient(120deg,#10233f,#174c70); color: white; margin-bottom: 1rem;}
.hero h1 {color:white; margin:0; font-size:2rem;}
.hero p {color:#d8e8f6; margin:.35rem 0 0 0;}
.small-note {color:#667085; font-size:.86rem;}
</style>
<div class="hero">
<h1>🛡️ MaskGuard</h1>
<p>Smart Data Masking & Role-Aware Database Security Platform</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.header("Demo Controls")
    st.selectbox("Active demo role", ROLES, key="role")
    st.caption("Role switcher is for demonstration. A production system must authenticate users and enforce roles server-side.")
    st.divider()
    st.write("**Database:** SQLite demo")
    st.success("Connected")
    st.caption("Synthetic sample records only")

tab_overview, tab_scan, tab_query, tab_audit, tab_integrity = st.tabs(
    ["Overview", "Sensitivity Scanner", "SQL Playground", "Audit Trail", "Data Integrity"])

with tab_overview:
    st.subheader("Privacy at query time")
    c1,c2,c3,c4 = st.columns(4)
    conn=get_conn()
    customers=conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    transactions=conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
    logs=conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    conn.close()
    c1.metric("Demo customers", customers)
    c2.metric("Transactions", transactions)
    c3.metric("User roles", len(ROLES))
    c4.metric("Audit events", logs)
    st.markdown("### How it works")
    st.write("1. Scan database schema and sample rows.")
    st.write("2. Tag sensitive columns as PII_HIGH or FINANCIAL_CONFIDENTIAL.")
    st.write("3. Execute a read-only SELECT query.")
    st.write("4. Apply the active role's masking policy to returned values.")
    st.write("5. Record the access and masking action in the audit trail.")
    st.info("Masking is applied to the displayed query result. The underlying customer and transaction records are not modified.")

with tab_scan:
    st.subheader("Automatic sensitivity detection")
    st.write("Detection combines column-name rules with sample-value patterns. Review tags before using this approach in a real bank.")
    if st.button("Scan database now", type="primary"):
        st.session_state.scan_results=scan_schema()
    if "scan_results" not in st.session_state:
        st.session_state.scan_results=scan_schema()
    st.dataframe(st.session_state.scan_results, use_container_width=True, hide_index=True)
    tagged=sum(1 for x in st.session_state.scan_results if x["tag"]!="NOT_TAGGED")
    st.caption(f"{tagged} sensitive columns tagged out of {len(st.session_state.scan_results)} scanned columns.")

with tab_query:
    st.subheader("Role-aware SQL playground")
    st.write(f"Current role: **{st.session_state.role}**")
    default_query = "SELECT customer_id, customer_name, phone, email, aadhaar, pan, account_number, balance FROM customers ORDER BY customer_id;"
    query=st.text_area("SQL query (read-only SELECT)", value=default_query, height=110)
    if st.button("Run query and apply masking", type="primary"):
        try:
            names, records=run_safe_select(query)
            masked=[]
            fields=set(); methods=set()
            for row in records:
                out={}
                for col in names:
                    method=policy_for_column(col)
                    if method!="show":
                        fields.add(col); methods.add(method)
                    out[col]=mask_value(row.get(col),method)
                masked.append(out)
            write_audit(st.session_state.role, query, sorted(fields), sorted(methods), "SUCCESS")
            st.session_state.last_original=records
            st.session_state.last_masked=masked
            st.session_state.last_fields=sorted(fields)
            st.success(f"Query completed. {len(masked)} row(s) returned.")
        except Exception as e:
            write_audit(st.session_state.role, query, [], [], "BLOCKED/FAILED")
            st.error(str(e))
    if "last_masked" in st.session_state:
        st.markdown("**Masked results shown to the active role**")
        st.dataframe(st.session_state.last_masked, use_container_width=True, hide_index=True)
        st.caption("Fields masked in this result: " + (", ".join(st.session_state.last_fields) if st.session_state.last_fields else "None"))
        with st.expander("Demo-only: compare original and masked output"):
            st.warning("Original values are shown only in this local demo comparison panel. Do not expose this panel to ordinary users in production.")
            st.dataframe(st.session_state.last_original, use_container_width=True, hide_index=True)

with tab_audit:
    st.subheader("Access and masking audit trail")
    conn=get_conn()
    logs=conn.execute("SELECT timestamp,user_role,action,query_text,sensitive_fields,masking_methods,status FROM audit_logs ORDER BY log_id DESC LIMIT 100").fetchall()
    conn.close()
    if logs:
        st.dataframe([dict(x) for x in logs], use_container_width=True, hide_index=True)
    else:
        st.info("No audit events yet. Run a query in SQL Playground.")
    st.caption("Raw customer values are not written to audit records.")

with tab_integrity:
    st.subheader("Original data integrity check")
    conn=get_conn()
    rows=conn.execute("SELECT * FROM customers ORDER BY customer_id").fetchall()
    conn.close()
    canonical=json.dumps([dict(r) for r in rows], sort_keys=True, default=str)
    current_hash=hashlib.sha256(canonical.encode()).hexdigest()
    if "baseline_hash" not in st.session_state:
        st.session_state.baseline_hash=current_hash
    st.metric("Customer table SHA-256 fingerprint", current_hash[:24] + "…")
    if current_hash == st.session_state.baseline_hash:
        st.success("Integrity check passed: customer records match the baseline captured when this app session started.")
    else:
        st.error("Integrity check differs from the session baseline.")
    st.write("Run queries under different roles, then return here. Query-time masking should not change this fingerprint.")

st.divider()
st.caption("MaskGuard hackathon demo • Synthetic data • Rule-based detection • Not a production banking security product")
