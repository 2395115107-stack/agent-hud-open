//! ZCode's coding plans, read as its usage page reads them: with the sign-in
//! ZCode holds for the plan's family, from the plan's own quota endpoint. A
//! login (`oauth:active_provider`) is one family's own; a BigModel plan is
//! also reached through the BigModel account linked to the login, while that
//! link is the login's own (its `userId` is the profile's id), as ZCode's
//! `materialFromSnapshot` has it.
use super::credentials::{str_field, Opener};
use super::{local_account, refused};
use crate::account::{account_id, Host, HttpFailure, HttpRequest, Reading, Unread};
use crate::coding_plans;
use serde_json::Value;
use std::time::Duration;

/// Each family's quota endpoint: BigModel's plan in China, Z.ai's abroad.
const BIGMODEL: &str = "https://open.bigmodel.cn/api/monitor/usage/quota/limit";
const ZAI: &str = "https://api.z.ai/api/monitor/usage/quota/limit";

/// A plan ZCode holds a sign-in for: its quota endpoint, a bearer token, and
/// whose plan it is (the linked BigModel account, else the login).
type Plan = (&'static str, String, String);

/// The plans `creds` holds a sign-in for.
fn plans(creds: &Value, opener: &Opener, uid: Option<&str>) -> Vec<Plan> {
    let open = |key: &str| creds[key].as_str().and_then(|raw| opener.open(raw).ok());
    let text = |key: &str| {
        open(key)
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
    };
    let object = |key: &str| text(key).and_then(|p| serde_json::from_str::<Value>(&p).ok());
    let field = |v: &Value, k: &str| str_field(&v[k]);
    let Some(login) = text("oauth:active_provider") else {
        return Vec::new();
    };
    let profile_id = object(&format!("oauth:{login}:user_info"))
        .and_then(|info| field(&info, "id").or_else(|| field(&info, "user_id")));
    let linked = object("oauth:linked_bigmodel").filter(|link| {
        field(link, "userId").is_some_and(|user| Some(user) == profile_id)
            && field(link, "customerId").is_some()
            && field(link, "accessToken").is_some()
    });
    [("bigmodel", BIGMODEL), ("zai", ZAI)]
        .into_iter()
        .filter_map(|(family, quota)| {
            let link = linked.as_ref().filter(|_| family == "bigmodel");
            if login != family && link.is_none() {
                return None;
            }
            Some((
                quota,
                link.and_then(|l| field(l, "accessToken"))
                    .or_else(|| text(&format!("oauth:{login}:access_token")))?,
                link.and_then(|l| field(l, "customerId"))
                    .or_else(|| profile_id.clone())
                    .or_else(|| uid.map(str::to_owned))?,
            ))
        })
        .collect()
}

/// The plans' windows and accounts; None when ZCode holds no plan's sign-in,
/// or the account has no such plan.
pub(super) fn read(
    host: &dyn Host,
    creds: &Value,
    opener: &Opener,
    profile: &(Option<String>, Option<String>, Option<String>),
) -> Result<Option<Reading>, Unread> {
    let (uid, email, name) = profile;
    let label = email.as_deref().or(name.as_deref()).unwrap_or("ZCode");
    let mut reading = Reading::empty("zcode");
    for (quota, token, account) in plans(creds, opener, uid.as_deref()) {
        let bearer = format!("Bearer {token}");
        let body = host
            .http_json(&HttpRequest {
                url: quota,
                secrets: &[("Authorization", &bearer)],
                headers: &[],
                body: None,
                timeout: Duration::from_secs(15),
            })
            .map_err(refused)?;
        // The service refuses an ended sign-in in its answer, with HTTP 200.
        if matches!(body["code"].as_i64(), Some(401 | 403)) {
            return Err(refused(HttpFailure::Status(401)));
        }
        let id = account_id("zcode", &[&account]);
        // No such plan on this account: a start plan may still be read below.
        let Some((quotas, level)) = coding_plans::signed_in_plan(&body, quota, &id)? else {
            continue;
        };
        reading.quotas.extend(quotas);
        reading
            .additional_accounts
            .push(local_account(id, label, level, email.as_deref()));
    }
    // The first plan's account is the reading's account; the others follow it.
    if !reading.additional_accounts.is_empty() {
        reading.account = Some(reading.additional_accounts.remove(0));
    }
    Ok(reading.account.is_some().then_some(reading))
}
