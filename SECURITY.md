# Security

Kavra is for targets you own or have written permission to test.

- Scope is enforced before every request, including redirect hops.
- Active checks (the exposure sweep) only run on missions where the
  operator explicitly approved them.
- Private/reserved addresses are blocked unless the mission is
  marked as a lab target.
- A request budget and pacing keep checks gentle.
- The dashboard binds to localhost by default. Set `KAVRA_TOKEN`
  before exposing it anywhere else.

Found a problem in Kavra itself? Open an issue with steps to
reproduce. Please do not include real target data.
