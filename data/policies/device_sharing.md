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
