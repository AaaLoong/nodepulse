use chrono::{Datelike, FixedOffset, NaiveDate, TimeZone};
use serde::{Deserialize, Serialize};

use crate::cores::ApplyCoordinator;
use crate::db::{Database, User};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetExecution {
    pub user_id: i64,
    pub user_name: String,
    pub period_key: String,
    pub prev_up: i64,
    pub prev_down: i64,
    pub missed_periods: i64,
    pub reactivated: bool,
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    let next_month = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1).unwrap()
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1).unwrap()
    };
    let this_month = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
    (next_month - this_month).num_days() as u32
}

/// Effective reset day in a given calendar month (clamps 29/30/31 to month end in short months/non-leap years).
pub fn effective_reset_day(year: i32, month: u32, configured_day: i32) -> u32 {
    let clamped_cfg = configured_day.clamp(1, 31) as u32;
    clamped_cfg.min(days_in_month(year, month))
}

fn prev_year_month(year: i32, month: u32) -> (i32, u32) {
    if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    }
}

fn period_key_of(year: i32, month: u32) -> String {
    format!("{:04}-{:02}", year, month)
}

fn parse_period_key(key: &str) -> Option<(i32, u32)> {
    let (y, m) = key.split_once('-')?;
    let year: i32 = y.parse().ok()?;
    let month: u32 = m.parse().ok()?;
    if (1..=12).contains(&month) {
        Some((year, month))
    } else {
        None
    }
}

fn months_between(from: (i32, u32), to: (i32, u32)) -> i64 {
    ((to.0 - from.0) as i64) * 12 + (to.1 as i64 - from.1 as i64)
}

/// Compute the latest reset period due at `now_ts` in business timezone (`tz_offset_secs`, default Asia/Shanghai UTC+8).
/// Returns `Some((period_key, missed_periods))` if a reset should execute now.
/// Guarantees:
/// - Short months / leap years clamp reset_day to month end (28/29/30/31).
/// - At most one reset per period_key.
/// - If multiple periods were missed during downtime, establishes ONLY the current period and reports `missed_periods`.
pub fn compute_due_reset_period(
    now_ts: i64,
    tz_offset_secs: i32,
    reset_day: i32,
    last_reset_period: &str,
    created_at: i64,
) -> Option<(String, i64)> {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(8 * 3600).unwrap());
    let now_dt = offset.timestamp_opt(now_ts, 0).single()?;
    let cur_y = now_dt.year();
    let cur_m = now_dt.month();
    let cur_eff_day = effective_reset_day(cur_y, cur_m, reset_day);

    let this_month_boundary = offset
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(cur_y, cur_m, cur_eff_day)?
                .and_hms_opt(0, 0, 0)?,
        )
        .single()?
        .timestamp();

    let (target_y, target_m, boundary_ts) = if now_ts >= this_month_boundary {
        (cur_y, cur_m, this_month_boundary)
    } else {
        let (py, pm) = prev_year_month(cur_y, cur_m);
        let prev_eff_day = effective_reset_day(py, pm, reset_day);
        let prev_boundary = offset
            .from_local_datetime(
                &NaiveDate::from_ymd_opt(py, pm, prev_eff_day)?
                    .and_hms_opt(0, 0, 0)?,
            )
            .single()?
            .timestamp();
        (py, pm, prev_boundary)
    };

    // Never trigger a reset for a boundary before the user existed
    if created_at > 0 && boundary_ts <= created_at {
        return None;
    }

    let target_key = period_key_of(target_y, target_m);
    if last_reset_period == target_key {
        return None;
    }

    if let Some(prev_ym) = parse_period_key(last_reset_period) {
        let diff = months_between(prev_ym, (target_y, target_m));
        if diff <= 0 {
            return None;
        }
        let missed = (diff - 1).max(0);
        Some((target_key, missed))
    } else {
        // First auto-reset after enabling: check how many months passed since creation
        let created_dt = offset.timestamp_opt(created_at.max(0), 0).single();
        let missed = if let Some(cdt) = created_dt {
            (months_between((cdt.year(), cdt.month()), (target_y, target_m)) - 1).max(0)
        } else {
            0
        };
        Some((target_key, missed))
    }
}

/// Evaluate all users with `auto_reset_enabled == true` and execute due calendar-month resets idempotently.
///
/// Concurrency note (B05 / Supervisor Check 001): callers executing concurrently with backup restore
/// or maintenance barriers SHOULD either hold `ApplyCoordinator::enter_mutation()` around this call
/// or invoke `run_due_auto_resets_coordinated()`.
pub fn run_due_auto_resets(
    db: &Database,
    now_ts: i64,
    tz_offset_secs: i32,
) -> Result<Vec<ResetExecution>, String> {
    let users = db.list_users()?;
    let mut executed = Vec::new();
    for u in users {
        if !u.auto_reset_enabled {
            continue;
        }
        let Some((period_key, missed)) = compute_due_reset_period(
            now_ts,
            tz_offset_secs,
            u.reset_day,
            &u.last_reset_period,
            u.created_at,
        ) else {
            continue;
        };

        let was_active = u.is_active(now_ts);
        if let Some((prev_up, prev_down)) =
            db.execute_periodic_reset(u.id, &period_key, missed, now_ts)?
        {
            let mut after: User = u.clone();
            after.up_bytes = 0;
            after.down_bytes = 0;
            let now_active = after.is_active(now_ts);
            let reactivated = !was_active && now_active;
            let desired_rev = db.bump_desired_revision().unwrap_or(0);
            let _ = db.append_audit_log(
                "system:auto-reset",
                "auto_reset_traffic",
                "user",
                &u.id.to_string(),
                "ok",
                &format!("reset-{}-{}", u.id, period_key),
                desired_rev,
                &serde_json::json!({
                    "user_id": u.id,
                    "period_key": period_key,
                    "prev_up_bytes": prev_up,
                    "prev_down_bytes": prev_down,
                    "missed_periods": missed,
                    "reactivated": reactivated,
                    "desired_revision": desired_rev
                })
                .to_string(),
            );
            executed.push(ResetExecution {
                user_id: u.id,
                user_name: u.name,
                period_key,
                prev_up,
                prev_down,
                missed_periods: missed,
                reactivated,
            });
        }
    }
    Ok(executed)
}

/// Barrier-coordinated auto-reset entry point (B05 / Supervisor Check 001):
/// Acquires `coordinator.enter_mutation().await` before writing DB and explicitly drops the guard
/// before returning so callers can safely invoke `coordinator.apply_from_db(...)` afterwards without
/// any lock-order inversion deadlock.
#[allow(dead_code)]
pub async fn run_due_auto_resets_coordinated(
    db: &Database,
    coordinator: &ApplyCoordinator,
    now_ts: i64,
    tz_offset_secs: i32,
) -> Result<Vec<ResetExecution>, String> {
    let mut_guard = coordinator.enter_mutation().await;
    let res = run_due_auto_resets(db, now_ts, tz_offset_secs);
    drop(mut_guard);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts_shanghai(s: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(&format!("{}+08:00", s))
            .unwrap()
            .timestamp()
    }

    #[test]
    fn test_short_months_and_leap_year_reset_day_clamping() {
        // Non-leap year Feb 2026
        assert_eq!(effective_reset_day(2026, 2, 31), 28);
        assert_eq!(effective_reset_day(2026, 2, 29), 28);
        // Leap year Feb 2028
        assert_eq!(effective_reset_day(2028, 2, 31), 29);
        assert_eq!(effective_reset_day(2028, 2, 29), 29);
        assert_eq!(effective_reset_day(2028, 2, 28), 28);
        // 30-day month April
        assert_eq!(effective_reset_day(2026, 4, 31), 30);
        // 31-day month March
        assert_eq!(effective_reset_day(2026, 3, 31), 31);
    }

    #[test]
    fn test_due_reset_month_end_and_idempotency_and_downtime_catchup() {
        let tz = 8 * 3600;
        let created = ts_shanghai("2026-01-10T12:00:00");

        // Before Feb 28 00:00 (reset_day=31) -> Jan 31 cycle already due
        let r1 = compute_due_reset_period(
            ts_shanghai("2026-02-27T23:59:59"),
            tz,
            31,
            "",
            created,
        );
        assert_eq!(r1, Some(("2026-01".to_string(), 0)));

        // Re-evaluating for same period returns None (at most once per cycle)
        assert_eq!(
            compute_due_reset_period(
                ts_shanghai("2026-02-27T23:59:59"),
                tz,
                31,
                "2026-01",
                created,
            ),
            None
        );

        // At Feb 28 00:00:00+08:00 -> Feb cycle fires (clamped from 31 -> 28)
        let r2 = compute_due_reset_period(
            ts_shanghai("2026-02-28T00:00:00"),
            tz,
            31,
            "2026-01",
            created,
        );
        assert_eq!(r2, Some(("2026-02".to_string(), 0)));

        // Downtime across multiple months (Feb -> June): establishes ONLY 2026-05 with missed=2 (Mar, Apr)
        let r3 = compute_due_reset_period(
            ts_shanghai("2026-06-05T10:00:00"),
            tz,
            31,
            "2026-02",
            created,
        );
        assert_eq!(r3, Some(("2026-05".to_string(), 2)));
    }

    #[test]
    fn test_run_due_auto_resets_idempotent_and_preserves_lifetime() {
        let db = Database::open(":memory:").unwrap();
        let created = ts_shanghai("2026-01-10T12:00:00");
        let uid = db
            .create_user(&User {
                id: 0,
                name: "auto-reset-alice".into(),
                core_id: String::new(),
                sub_token: "auto_reset_tok_12345".into(),
                vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "Hy2PasswordReset01".into(),
                enabled: true,
                up_bytes: 500,
                down_bytes: 700,
                quota_bytes: 1000, // currently over quota
                expire_at: 0,
                note: String::new(),
                created_at: created,
                version: 1,
                total_up_lifetime: 500,
                total_down_lifetime: 700,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: true,
                reset_day: 31,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        let now = ts_shanghai("2026-02-01T00:05:00");
        let first = run_due_auto_resets(&db, now, 8 * 3600).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].user_id, uid);
        assert_eq!(first[0].period_key, "2026-01");
        assert_eq!((first[0].prev_up, first[0].prev_down), (500, 700));
        assert!(first[0].reactivated);

        // Add 55 new bytes after reset
        let u_after = db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!((u_after.up_bytes, u_after.down_bytes), (0, 0));
        assert_eq!(
            (u_after.total_up_lifetime, u_after.total_down_lifetime),
            (500, 700)
        );
        db.add_user_traffic(u_after.effective_core_id(), 20, 35).unwrap();

        // Re-running in the same cycle MUST NOT clear the 55 newly added bytes
        let second = run_due_auto_resets(&db, now + 60, 8 * 3600).unwrap();
        assert!(second.is_empty());
        let u_final = db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(u_final.used_bytes(), 55);
        assert_eq!(
            u_final.total_up_lifetime + u_final.total_down_lifetime,
            1255
        );
    }

    #[tokio::test]
    async fn test_coordinated_reset_respects_maintenance_barrier() {
        let db = Database::open(":memory:").unwrap();
        let coord = ApplyCoordinator::default();
        let created = ts_shanghai("2026-01-10T12:00:00");
        let uid = db
            .create_user(&User {
                id: 0,
                name: "barrier-user".into(),
                core_id: String::new(),
                sub_token: "barrier_tok_123456".into(),
                vless_uuid: "22222222-2222-4333-8444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "Hy2PasswordBarrier".into(),
                enabled: true,
                up_bytes: 100,
                down_bytes: 200,
                quota_bytes: 1000,
                expire_at: 0,
                note: String::new(),
                created_at: created,
                version: 1,
                total_up_lifetime: 100,
                total_down_lifetime: 200,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: true,
                reset_day: 31,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        let barrier = coord.acquire().await;
        assert!(coord.is_maintenance_active());
        let db_bg = db.clone();
        let coord_bg = coord.clone();
        let now = ts_shanghai("2026-02-01T00:05:00");
        let handle = tokio::spawn(async move {
            run_due_auto_resets_coordinated(&db_bg, &coord_bg, now, 8 * 3600).await
        });

        // While exclusive maintenance barrier is held, auto-reset MUST NOT mutate DB
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(db.find_user_by_id(uid).unwrap().unwrap().used_bytes(), 300);

        drop(barrier);
        let executed = handle.await.unwrap().unwrap();
        assert_eq!(executed.len(), 1);
        assert_eq!(db.find_user_by_id(uid).unwrap().unwrap().used_bytes(), 0);
    }
}
