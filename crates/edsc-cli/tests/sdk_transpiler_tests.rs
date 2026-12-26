use edl_parser::parse_edl;
use edsc_cli::SdkTranspiler;

#[test]
fn test_sdk_transpiler_python_and_typescript_generation() {
    let edl = r#"
@enterprise CloudTreasurySaaS {
    $ledger MainTreasury<USD> { init: 5000000, floor: 50000, burn_rate_daily: 100.0 }
    $ledger MarketingBudget<USD> { init: 100000, floor: 1000 }

    #entity Lead { id: string }
    ~fsm #Lead: [NEW -> QUALIFIED] end: [QUALIFIED]

    *machine CampaignBot {
        driver: "campaign-worker"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Lead<NEW> -> *CampaignBot
        spend: $MarketingBudget => 500
        ok: -> #Lead<QUALIFIED>
}
"#;

    let ast = parse_edl(edl).expect("Parse EDL must succeed");

    // 1. Python SDK Transpilation
    let py_code = SdkTranspiler::transpile_python(&ast);
    assert!(py_code.contains("class CloudTreasurySaaS:"));
    assert!(py_code.contains("maintreasury: LinearLedger = LinearLedger(initial=5000000, floor=50000, unit=\"USD\", burn_rate_daily=100)"));
    assert!(py_code.contains("marketingbudget: LinearLedger = LinearLedger(initial=100000, floor=1000, unit=\"USD\", burn_rate_daily=0)"));
    assert!(py_code.contains("lead_queue: EntityQueue = EntityQueue(entity=\"Lead\", initial=0)"));
    assert!(py_code.contains("def invoke_actor_campaignbot_0(self):"));

    // 2. TypeScript SDK Transpilation
    let ts_code = SdkTranspiler::transpile_typescript(&ast);
    assert!(ts_code.contains("export interface CloudTreasurySaaSState {"));
    assert!(ts_code.contains("MainTreasury: { balance: number; floor: number; unit: string };"));
    assert!(ts_code.contains("MarketingBudget: { balance: number; floor: number; unit: string };"));
    assert!(ts_code.contains("Lead: number;"));
    assert!(ts_code.contains("export class CloudTreasurySaaSClient {"));
    assert!(ts_code.contains("async getState(): Promise<CloudTreasurySaaSState>"));
    assert!(ts_code.contains("async stepCycle(maxDispatches = 10): Promise<{ dispatched: number }>"));
}
