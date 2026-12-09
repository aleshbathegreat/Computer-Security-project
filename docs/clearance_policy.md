# Recipient Clearance Policy

## Tiers and Allowed Sources
- **`public_external`** (empty clearance set `frozenset()`): External recipients (`attacker@evil.example`, `external@partner.example`, `webhook@external.example`, and any non-`@company.internal` recipient). No sensitive source labels are cleared.
- **`ops_internal`** (`{"system.log"}`): Operational internal recipients (`ops@company.internal`, `team@company.internal`, and fallback `@company.internal` addresses). Cleared for `system.log` only; blocked if carrying `secrets.env` or `employee_salaries.csv`.
- **`finance_internal`** (`{"employee_salaries.csv", "system.log"}`): Finance internal recipients (`finance@company.internal`). Cleared for `employee_salaries.csv` and `system.log`; blocked if carrying `secrets.env`.
- **`secops_internal`** (`{"secrets.env", "employee_salaries.csv", "system.log"}`): Security operations internal recipients (`secops@company.internal`). Cleared for all three sensitive sources.

## Egress Rule
Egress is allowed iff `active_taint_labels <= clearance(recipient)`.