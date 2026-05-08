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
