# EDL Cheat Sheet (~60 lines)

Minimal valid enterprise structure:

```edl
@enterprise AcmeCorp {
    $ledger Vault<USD> { init: 25000, floor: 5000, burn_rate_daily: 100, role: operating }

    #entity Order { id: string }
    ~fsm #Order: [RECEIVED -> FULFILLED | ESCALATED | FAILED] end: [FULFILLED, FAILED]

    *ai FulfillmentBot {
        driver: "claude-3-7-sonnet"
        allow_tools: ["shopify:fulfill", "filesystem:*"]
        deny_tools: ["treasury:withdraw"]
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }
    }

    *human FounderSteward {
        driver: "human-steward-chief"
        allow_tools: ["shopify:fulfill", "treasury:*"]
        ~dist { latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }
    }

    #Order<RECEIVED> -> *FulfillmentBot
        spend: $Vault => 15
        ok: -> #Order<FULFILLED>
        err: ?escalate -> #Order<ESCALATED>

    #Order<ESCALATED> -> *FounderSteward
        spend: $Vault => 25
        ok: -> #Order<FULFILLED>
        err: ?escalate -> #Order<FAILED>

    @ingress shopify "order.paid" -> #Order<RECEIVED>
    @egress #Order<FULFILLED> -> shopify "fulfill" { task_id: task_id, transition: transition }
}
```

## Circuit & Compiler Rules (Enforced by `edsc check`)
- **Dead-end states (`E1801`)**: Every state with no outgoing transition must be listed in `end: [...]`.
- **No free burn (`E1804`)**: Any ledger with `burn_rate_daily > 0` must receive `settle:` inflow or declare `role: operating`.
- **Least privilege (`E1703`)**: Every actor reaching an `@egress` state via `ok:`/`err:` must permit `<tool>:<action>` in `allow_tools` (and not block it in `deny_tools`).
- **Valid `@egress` refs (`E1702`)**: Allowed built-in template variables are `task_id`, `transition`, `actor`, `source`, `spend`.
- **Valid `@egress` tool IDs (`E1701`)**: Lowercase ASCII `[a-z][a-z0-9_]*` (`shopify`, `slack`, `hubspot`, `linear`, `coolify`, `stripe`, `email`, etc.).
- **Critical tasks (`E0405`)**: Any transition with `risk: critical` requires `skills: ["critical_change"]` on the executing actor.
- **Formatting**: Run `edsc fmt <file.edl>` after manual edits.
