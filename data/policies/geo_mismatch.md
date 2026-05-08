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
