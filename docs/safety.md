# Safety model

1. **Scope first.** Hosts are declared per mission (exact or
   `*.suffix`). Every request and redirect hop is checked against
   the scope before it leaves.
2. **Private stays private.** Targets resolving to private,
   loopback, or reserved addresses are refused unless the mission
   is explicitly a lab mission.
3. **Active needs approval.** The exposure sweep only runs when the
   mission carries the operator's active-check approval.
4. **Budget and pacing.** A mission has a hard request budget and a
   delay between requests. When the budget is gone, probes stop.
5. **Evidence, not vibes.** Findings carry the request/response
   facts that produced them, and exposure hits need a content
   signature, not just a 200.
6. **Paper trail.** The ledger records plans, refusals, results,
   and retest verdicts with timestamps.
