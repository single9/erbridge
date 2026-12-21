use erbridge_core::tenant::{Tenant, TenantSet, new_token};

#[test]
fn test_tenant_set_memory_limit() {
    let mut tenants = Vec::new();
    // 模擬攻擊者連續發送 10,000 個註冊請求
    for i in 0..10000 {
        tenants.push(tenant_helper(
            &format!("t{}", i),
            &new_token(),
            &format!("host{}.com", i),
        ));
    }

    // 驗證系統是否會拒絕超過 1000 個租戶的請求
    let result = TenantSet::new(tenants, vec![]);

    // 如果你的代碼還沒實作上限檢查，這個測試預期會失敗，
    // 這正是我們需要修補的地方。
    assert!(result.is_err(), "系統應該拒絕超過 1000 個租戶的註冊");
}

fn tenant_helper(name: &str, token: &str, sni: &str) -> Tenant {
    Tenant {
        name: name.into(),
        psk: new_token_psk(token),
        sni: sni.into(),
        max_conns: 8,
        disabled: false,
    }
}

fn new_token_psk(token: &str) -> erbridge_core::noise::Psk {
    erbridge_core::noise::derive_psk(token)
}
