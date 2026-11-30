# MaskGuard – Zenith Hackathon BFSI-01 Demo

A Streamlit demo for the Smart Data Masking System problem statement.

## Run locally

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Create and activate a virtual environment (recommended).
4. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. Start the demo:

   ```bash
   streamlit run app.py
   ```

6. Open the local URL shown by Streamlit (usually http://localhost:8501).

## Included demo features

- Synthetic banking customers and transactions in SQLite.
- Schema + sample-value scanning.
- Rule-based sensitivity tags: `PII_HIGH` and `FINANCIAL_CONFIDENTIAL`.
- Role-specific policies for Customer Support, Analyst, Auditor and Database Admin.
- Redaction, partial masking and HMAC-SHA256 demonstration hashing.
- Read-only SELECT query playground.
- Audit trail for successful and blocked query attempts.
- Customer-table fingerprint to demonstrate that query-time masking does not update stored records.

## Validation example (matches the presentation)

Input: a synthetic customer row contains phone, email, Aadhaar-like, PAN-like, account and balance fields.

Steps:
1. Scan schema and sample values.
2. Assign sensitivity tags using configured rules.
3. Run the same SELECT query under different demo roles.
4. Apply the role's configured masking methods to result values.
5. Write an audit event without storing raw customer values.
6. Compare the customer-table fingerprint with the session baseline.

Expected output: different roles see different masked values, an audit event is recorded, and the underlying customer table remains unchanged.

## Important limitations / honesty notes

- This is a local hackathon demo, not a production-ready banking security product.
- The role selector simulates roles for demonstration. Production deployment must use real authentication, server-side authorization, secure secrets management and controlled database credentials.
- This packaged demo currently runs on SQLite. PostgreSQL is a planned second backend and must be implemented and tested before claiming two-backend support.
- The detection rules are illustrative. Sample-pattern detection can produce false positives/negatives; an administrator should review tags.
- The query playground accepts a single read-only SELECT statement. It is a demo safety restriction, not a full SQL proxy.
- The hash output uses a demo HMAC key in source code. Replace it with a securely managed secret in any real deployment.
- All records are fictional synthetic examples. Do not use real customer data.

## Suggested test

1. Open SQL Playground.
2. Run the default SELECT query as Customer Support.
3. Switch to Analyst and run the same query.
4. Compare masked output.
5. Open Audit Trail and confirm events are logged.
6. Open Data Integrity and confirm the fingerprint remains unchanged.
