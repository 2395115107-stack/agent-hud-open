use super::credentials::{credential_key_from_secret, open_value, v2_dir, Opener};
use super::*;
use crate::account::account_id;
use crate::account::fake::FakeHost;
use crate::account::Answer;
use crate::account::HttpFailure;
use serde_json::json;

fn home() -> String {
    std::env::temp_dir()
        .join("agent-hud-zcode-fixture")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn decrypts_official_enc_v1_fixture_and_queries_zcode_balance_with_bundle_version() {
    let key =
        credential_key_from_secret("zcode-credential-fallback:darwin:/Users/zcode-test:test-user");
    let cipher = "enc:v1:AAECAwQFBgcICQoL.NTIF8rgqI66J7hvPIwTD8g.QTtgwDlfAEvz72ttQggYC2KZyVwLVA";
    assert_eq!(
        open_value(cipher, &key).as_deref(),
        Some("official-fixture-token")
    );

    let base = home();
    let creds_path = std::path::Path::new(&base).join(".zcode/v2/credentials.json");
    let plist_path = std::path::Path::new(&base).join("Applications/ZCode.app/Contents/Info.plist");
    let host = FakeHost::new(&base)
        .env(
            "ZCODE_CREDENTIAL_SECRET",
            "zcode-credential-fallback:darwin:/Users/zcode-test:test-user",
        )
        .file(
            plist_path.to_str().unwrap(),
            "<plist><dict><key>CFBundleShortVersionString</key><string>3.17.2</string></dict></plist>",
        )
        .file(
            creds_path.to_str().unwrap(),
            &json!({
                "zcodejwttoken": cipher,
                "oauth:active_provider": "bigmodel",
                "oauth:bigmodel:user_info": json!({
                    "id": "z-user-1",
                    "email": "zcode@example.com",
                    "name": "ZCode User"
                }).to_string(),
            })
            .to_string(),
        )
        .answer_for(
            "https://zcode.z.ai/api/v1/zcode-plan/billing/balance?app_version=3.17.2",
            "Bearer official-fixture-token",
            Ok(json!({
                "success": true,
                "data": {
                    "plans": [{"name": "ZCode Pro", "status": "active"}],
                    "balances": [{
                        "name": "Monthly Credits",
                        "total_units": 1000,
                        "used_units": 250,
                        "remaining_units": 750,
                        "period_end": 1_796_083_200_i64
                    }]
                }
            })),
        );

    let reading = read(&host).unwrap();
    assert_eq!(reading.provider, "zcode");
    assert_eq!(reading.quotas.len(), 1);
    assert_eq!(reading.quotas[0]["vendor"], "zcode");
    assert_eq!(reading.quotas[0]["usedPercent"], 25.0);
    assert_eq!(reading.quotas[0]["nativeUsage"]["capacity"], 1000.0);
    assert_eq!(reading.quotas[0]["nativeUsage"]["unit"], "units");
    let acc = reading.account.unwrap();
    assert_eq!(acc["provider"], "zcode");
    assert_eq!(acc["plan"], "ZCode Pro");
    assert_eq!(acc["email"], "zcode@example.com");

    // 401 maps to signedOut.
    let expired = host.answer_for(
        "https://zcode.z.ai/api/v1/zcode-plan/billing/balance?app_version=3.17.2",
        "Bearer official-fixture-token",
        Err(HttpFailure::Status(401)),
    );
    assert_eq!(read(&expired).err().unwrap().kind(), "signedOut");
}

const V2_PATH: &str = "/tmp/zc/.zcode/v2/credentials.json";

/// `V2_PATH` as `read` builds it from the home folder, with this system's separators.
fn v2_path() -> std::path::PathBuf {
    v2_dir(&FakeHost::new("/tmp/zc")).join("credentials.json")
}

/// The account for `v2_path`: ZCode hashes the path as written on its own system.
fn v2_account() -> String {
    let hash = ring::digest::digest(
        &ring::digest::SHA256,
        v2_path().to_string_lossy().as_bytes(),
    );
    hash.as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn zcode_4_files_its_key_under_the_hash_of_its_credentials_path_as_the_system_writes_it() {
    // Joined part by part, so Windows gets a backslash before every part, as ZCode's
    // Node code writes the path it hashes; "/tmp/zc/.zcode/v2/credentials.json" on Unix.
    let host = FakeHost::new("/tmp/zc");
    let native = host
        .home()
        .join(".zcode")
        .join("v2")
        .join("credentials.json");
    assert_eq!(v2_path().to_string_lossy(), native.to_string_lossy());
}
/// Sealed by Node's crypto as ZCode 4.0 does, under 32 bytes of 7.
const V2_OS: &str = "enc:v2:os:4bb06f8e4e3a7715d201d573:AQEBAQEBAQEBAQEB.olvYDp-KcMF_owVnlh9o6A.ANOk0fnHmHujsfFVH1wVXw";
const V2_OS_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

fn v2_host(key: Answer<String>) -> FakeHost {
    let mut host = FakeHost::new("/tmp/zc");
    host.secrets
        .insert(format!("ZCode Credential Encryption|{}", v2_account()), key);
    host
}

#[test]
fn opens_zcode_4_values_with_the_key_from_the_credential_store() {
    let host = v2_host(Answer::Found(format!("{V2_OS_KEY}\n")));
    let opener = Opener::new(&host, v2_path());
    assert_eq!(opener.open(V2_OS).unwrap(), "v2-fixture-token");
}

#[test]
fn zcode_4_values_under_another_key_are_not_unlocked() {
    let host = v2_host(Answer::Found(
        "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg".into(),
    ));
    let opener = Opener::new(&host, v2_path());
    assert_eq!(
        opener.open(V2_OS).unwrap_err().reason(),
        "ZCode's encrypted sign-in could not be unlocked."
    );
}

#[test]
fn zcode_4_says_why_its_key_could_not_be_read_instead_of_signed_out() {
    for (answer, kind, reason) in [
        (Answer::Denied, "failed", "ZCode encrypted its sign-in, and keychain access was refused. Agent HUD asks again after it restarts."),
        (Answer::Missing, "failed", "ZCode encrypted its sign-in, but its keychain item is missing."),
        (Answer::Unsupported, "failed", "ZCode encrypted its sign-in; this system cannot unlock it yet."),
    ] {
        let host = v2_host(answer).file(
            V2_PATH,
            &json!({ "zcodejwttoken": V2_OS }).to_string(),
        );
        let unread = read(&host).err().unwrap();
        assert_eq!((unread.kind(), unread.reason()), (kind, reason));
        assert!(host.asked.borrow().is_empty());
    }
}

#[test]
fn opens_zcode_4_values_under_a_managed_secret_file() {
    let host = FakeHost::new("/tmp/zc").file(
        "/tmp/zc/.zcode/v2/credential-secret",
        "managed-secret-0123456789abcdefghijklmnop",
    );
    let opener = Opener::new(&host, v2_path());
    assert_eq!(
        opener
            .open("enc:v2:env:0653c83e72b32bebce1be480:AQEBAQEBAQEBAQEB.eYr2PijK4Y9BtSsY-yibbA.QtRkl4D0T-Q99NXI")
            .unwrap(),
        "v2-env-token"
    );
}

#[test]
fn an_unknown_zcode_format_is_not_sent_as_a_token() {
    let host = FakeHost::new("/tmp/zc").file(
        V2_PATH,
        &json!({ "zcodejwttoken": "enc:v3:something" }).to_string(),
    );
    assert_eq!(
        read(&host).err().unwrap().reason(),
        "ZCode encrypted its sign-in; this system cannot unlock it yet."
    );
    assert!(host.asked.borrow().is_empty());
}

const QUOTA: &str = "https://open.bigmodel.cn/api/monitor/usage/quota/limit";
const BALANCE: &str = "https://zcode.z.ai/api/v1/zcode-plan/billing/balance?app_version=3.17.2";

/// ZCode's sign-in of the `family` login, its `oauth` values kept in plain
/// text as a file ZCode 3 wrote may. The profile is `user-1`'s; when `linked`
/// names a user, that user's BigModel account is linked to the login.
fn sign_in(family: &str, linked: Option<&str>) -> Value {
    let mut creds = json!({"zcodejwttoken": "fixture-token", "oauth:active_provider": family});
    creds[format!("oauth:{family}:access_token")] = json!("plan-token");
    creds[format!("oauth:{family}:user_info")] =
        json!(r#"{"id":"user-1","email":"coder@example.com"}"#);
    if let Some(user) = linked {
        creds["oauth:linked_bigmodel"] = json!(format!(
            r#"{{"userId":"{user}","customerId":"customer-1","accessToken":"plan-token"}}"#
        ));
    }
    creds
}

/// A host whose ZCode holds `creds`.
fn signed_in(creds: &Value) -> FakeHost {
    FakeHost::new("/tmp/zc").file(V2_PATH, &creds.to_string())
}

/// The plan's credit windows as BigModel answers them: five hours and a week.
fn credit_limits() -> Value {
    let soon = chrono::Utc::now().timestamp_millis() + 3_600_000;
    json!({"success": true, "code": 200, "data": {"level": "lite", "limits": [
        {"type": "CREDIT_LIMIT", "unit": 3, "number": 5, "usage": 2000, "currentValue": 500, "remaining": 1500, "percentage": 25, "nextResetTime": soon},
        {"type": "CREDIT_LIMIT", "unit": 6, "number": 1, "usage": 1000, "currentValue": 50, "remaining": 950, "percentage": 5, "nextResetTime": soon + 604_800_000},
    ]}})
}

/// Zhipu's answer for an account with no coding plan.
fn no_plan() -> Value {
    json!({"code": 500, "success": false, "msg": "The current user does not have a coding plan"})
}

/// The balance of a start plan.
fn start_plan() -> Value {
    json!({"success": true, "data": {"plans": [{"name": "ZCode Pro", "status": "active"}], "balances": []}})
}

/// Each window without its account and reset time (it has one), which the
/// answer fixes.
fn windows(quotas: &[Value]) -> Value {
    let mut brief = Vec::new();
    for q in quotas {
        let account = q["accountId"].as_str().unwrap();
        brief.push(json!({"id": q["id"].as_str().unwrap().strip_prefix(account), "vendor": q["vendor"],
            "window": q["windowDurationSeconds"].as_f64(), "used": q["usedPercent"].as_f64(), "reset": q["resetAt"].is_string(),
            "native": q["nativeUsage"], "source": q["consumerSource"], "routes": q["consumerRoutes"]}));
    }
    json!(brief)
}

/// That `host` was asked exactly `requests`, each an address and its sign-in.
fn asked(host: &FakeHost, requests: &[(&str, &str)]) {
    let requests: Vec<_> = requests
        .iter()
        .map(|(url, token)| (url.to_string(), Some(format!("Bearer {token}"))))
        .collect();
    assert_eq!(*host.asked.borrow(), requests);
}

#[test]
fn reads_the_coding_plan_through_the_bigmodel_account_linked_to_the_login() {
    let host = signed_in(&sign_in("zai_cn", Some("user-1")));
    let host = host.answer_for(QUOTA, "Bearer plan-token", Ok(credit_limits()));
    let reading = read(&host).unwrap();
    let mut account = reading.account.unwrap();
    account.as_object_mut().unwrap().remove("checkedAt");
    assert_eq!(
        account,
        json!({"id": account_id("zcode", &["customer-1"]), "provider": "zcode", "label": "coder@example.com",
        "email": "coder@example.com", "plan": "lite", "signIn": "local"})
    );
    assert_eq!(
        windows(&reading.quotas),
        json!([
            {"id": ":CREDIT_LIMIT:3:5", "vendor": "zcode", "window": 18000.0, "used": 25.0, "reset": true,
             "native": {"used": 500.0, "capacity": 2000.0, "unit": "credits"}, "source": "zcode", "routes": ["zhipuai-coding-plan", "pi#zai-coding-cn"]},
            {"id": ":CREDIT_LIMIT:6:1", "vendor": "zcode", "window": 604800.0, "used": 5.0, "reset": true,
             "native": {"used": 50.0, "capacity": 1000.0, "unit": "credits"}, "source": "zcode", "routes": ["zhipuai-coding-plan", "pi#zai-coding-cn"]},
        ])
    );
    // The plan's endpoint alone: the start plan's is not asked.
    asked(&host, &[(QUOTA, "plan-token")]);
}

#[test]
fn a_login_of_the_plan_family_reads_it_with_its_own_sign_in() {
    let host = signed_in(&sign_in("bigmodel", None));
    let host = host.answer_for(QUOTA, "Bearer plan-token", Ok(credit_limits()));
    let reading = read(&host).unwrap();
    let id = account_id("zcode", &["user-1"]);
    assert_eq!(reading.account.unwrap()["id"], id.as_str());
    assert_eq!(reading.quotas.len(), 2);
    asked(&host, &[(QUOTA, "plan-token")]);
}

#[test]
fn without_a_coding_plan_the_start_plan_is_read_as_before() {
    let host = signed_in(&sign_in("bigmodel", None));
    let host = host
        .answer_for(QUOTA, "Bearer plan-token", Ok(no_plan()))
        .answer_for(BALANCE, "Bearer fixture-token", Ok(start_plan()));
    let reading = read(&host).unwrap();
    assert_eq!(reading.account.unwrap()["plan"], "ZCode Pro");
    asked(&host, &[(QUOTA, "plan-token"), (BALANCE, "fixture-token")]);
}

#[test]
fn a_linked_account_of_another_login_is_not_used() {
    let host = signed_in(&sign_in("zai_cn", Some("someone-else")));
    let host = host.answer_for(BALANCE, "Bearer fixture-token", Ok(start_plan()));
    assert!(read(&host).unwrap().account.is_some());
    asked(&host, &[(BALANCE, "fixture-token")]);
}

#[test]
fn an_ended_coding_plan_sign_in_is_signed_out() {
    // The service refuses it in the answer as well as with the status.
    for answer in [Err(HttpFailure::Status(401)), Ok(json!({"code": 403}))] {
        let host = signed_in(&sign_in("zai_cn", Some("user-1")));
        let host = host.answer_for(QUOTA, "Bearer plan-token", answer);
        assert_eq!(read(&host).err().unwrap().kind(), "signedOut");
    }
}
