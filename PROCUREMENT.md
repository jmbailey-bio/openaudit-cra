# OpenAudit CRA procurement

**USD per month** · Free $0 · Pro $39 · Team $119 · Org $299. The **$149 Cloud Bundle** covers both Team editions, saving $49 per month. Org features are separate.

For an Annex VII documentation export, review **CRA Org**. Free checks selected BSI TR-03183-2 inventory fields. Neither review establishes conformity.

## Purchase and account controls

Use **View plan** in a trusted OpenAudit PR report when available. Confirm the product, renewal price and purchaser email at checkout. [Polar is the merchant of record](https://polar.sh/features/merchant-of-record). It handles applicable US sales tax and GST and applies reverse charge to qualifying EU business purchases. Enter a valid VAT ID at checkout.

Open the [Northwatch BioSystems customer portal](https://polar.sh/northwatch-biosystems/portal) with the purchase email.

- **Orders** · After checkout, edit the invoice’s legal name, billing address and tax or VAT ID. Download the invoice and payment receipt. Use Print to PDF if needed. Edits may leave tax unchanged.
- **Subscriptions** · Cancel renewal anytime. Team account owners can assign a billing manager under [Billing](https://polar.sh/docs/features/customer-portal/introduction).
- **[License keys](https://polar.sh/docs/features/benefits/license-keys)** · Rotate an exposed key, then replace it in private CI. The old value stops validating immediately. Deactivate individual runner activations only where enabled. Rotation preserves activations.

## What leaves the runner

| Mode | Data flow |
| --- | --- |
| Free CLI and scan steps | Local analysis. No source uploads, LLM calls or telemetry. |
| CRA advisory | Hosted `auto` can fetch bulk KEV and OSV feeds, revealing ecosystem, timing and runner IP. Use `offline` with a fresh snapshot. Inventory mode skips feeds. |
| GitHub | Summaries can show paths or package names. PR comments and SARIF uploads are opt-in. |
| Paid validation | A supported paid client can contact [Polar for license validation](https://polar.sh/docs/api-reference/2026-10/customer_portal/validate-license-key) only when you supply `OPENAUDIT_LICENSE_KEY`. Free Actions never validate keys. |

## Pinned GitHub Actions

Paste either step after a trusted, read-only checkout on Linux with Python 3.11 or 3.12. Use a supported inventory at `sbom.json` or an eligible file such as `AGENTS.md`. These pins identify the released commits.

~~~yaml
- name: CRA inventory (v1.1.0)
  uses: jmbailey-bio/openaudit-cra-action@1dd1bea59fcc67ed44cee3922e146af99e04234c
  with:
    sbom-file: sbom.json
    public-catalogs: 'offline'
- name: AgentGate scan (v1.0.0)
  uses: jmbailey-bio/openaudit-agentgate-action@a66623f72bb49ba2c359e49bf9ce6adc5896c39b
~~~
