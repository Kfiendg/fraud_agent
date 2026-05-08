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
