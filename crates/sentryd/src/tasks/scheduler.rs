//! Cron-like scheduler for tasks that run at given times (port of
//! `tasks/scheduler`). Configuration example:
//!
//! ```json
//! "schedule": [
//!     {"weekday": [5, 6], "time": ["09:00:00", "23:00"]},
//!     {"weekday": [4], "minute": [30]}
//! ]
//! ```

use chrono::{DateTime, Datelike, Local, NaiveTime, Timelike};
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Daily times, `15:04:05` or `15:04`.
    pub time: Vec<String>,
    /// 0 is Sunday. Empty means every day.
    pub weekday: Vec<u32>,
    pub hour: Vec<u32>,
    pub minute: Vec<u32>,
    pub second: Vec<u32>,
    pub repeat: bool,
}

pub struct Scheduler {
    config: Config,
    times: Vec<(u32, u32, u32)>,
    last: Option<i64>,
}

impl Scheduler {
    pub fn new(config: Config) -> Scheduler {
        let times = config
            .time
            .iter()
            .filter_map(|t| {
                let parsed =
                    NaiveTime::parse_from_str(t, "%H:%M:%S").or_else(|_| NaiveTime::parse_from_str(t, "%H:%M"));
                match parsed {
                    Ok(tm) => Some((tm.hour(), tm.minute(), tm.second())),
                    Err(e) => {
                        crate::error!("[tasks-scheduler] invalid daily time {}: {}", t, e);
                        None
                    }
                }
            })
            .collect();
        Scheduler {
            config,
            times,
            last: None,
        }
    }

    /// Whether a job is due at `now`. Besides the daily times, the finest
    /// unit set among hour/minute/second gives the resolution: coarser
    /// units left empty match anything, finer ones match 0. E.g. `minute:
    /// [30]` fires every hour at hh:30:00.
    pub fn matches<T: Datelike + Timelike>(&self, now: &T) -> bool {
        let c = &self.config;
        if !c.weekday.is_empty() && !c.weekday.contains(&now.weekday().num_days_from_sunday()) {
            return false;
        }
        let hms = (now.hour(), now.minute(), now.second());
        if self.times.contains(&hms) {
            return true;
        }
        let units = [(&c.hour, hms.0), (&c.minute, hms.1), (&c.second, hms.2)];
        let Some(finest) = units.iter().rposition(|(set, _)| !set.is_empty()) else {
            return false;
        };
        units.iter().enumerate().all(|(i, (set, v))| {
            if set.is_empty() {
                i < finest || *v == 0
            } else {
                set.contains(v)
            }
        })
    }

    /// Waits for the next second the schedule matches.
    pub async fn tick(&mut self) -> DateTime<Local> {
        loop {
            let nanos = Local::now().timestamp_subsec_nanos().min(999_999_999);
            tokio::time::sleep(Duration::from_nanos(u64::from(1_000_000_000 - nanos))).await;
            let now = Local::now();
            if self.last != Some(now.timestamp()) && self.matches(&now) {
                self.last = Some(now.timestamp());
                return now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(day: u32, h: u32, m: u32, s: u32) -> chrono::NaiveDateTime {
        // 2025-06-01 is a Sunday.
        NaiveDate::from_ymd_opt(2025, 6, day)
            .unwrap()
            .and_hms_opt(h, m, s)
            .unwrap()
    }

    fn sched(json: &str) -> Scheduler {
        Scheduler::new(serde_json::from_str(json).unwrap())
    }

    #[test]
    fn matching() {
        let s = sched(r#"{"weekday": [5, 6], "time": ["09:00:00", "23:00"]}"#);
        assert!(s.matches(&at(6, 9, 0, 0)));
        assert!(s.matches(&at(7, 23, 0, 0)));
        assert!(!s.matches(&at(7, 23, 0, 1)));
        assert!(!s.matches(&at(1, 9, 0, 0)));

        let s = sched(r#"{"minute": [30]}"#);
        assert!(s.matches(&at(1, 4, 30, 0)) && s.matches(&at(3, 17, 30, 0)));
        assert!(!s.matches(&at(1, 4, 30, 1)) && !s.matches(&at(1, 4, 31, 0)));

        let s = sched(r#"{"hour": [2], "second": [15, 45]}"#);
        assert!(s.matches(&at(1, 2, 10, 15)) && s.matches(&at(1, 2, 59, 45)));
        assert!(!s.matches(&at(1, 3, 10, 15)) && !s.matches(&at(1, 2, 10, 16)));

        let s = sched(r#"{"hour": [8], "minute": [5]}"#);
        assert!(s.matches(&at(1, 8, 5, 0)) && !s.matches(&at(1, 8, 5, 1)) && !s.matches(&at(1, 8, 6, 0)));

        let s = sched(r#"{"hour": [8]}"#);
        assert!(s.matches(&at(1, 8, 0, 0)) && !s.matches(&at(1, 8, 1, 0)));

        assert!(!sched(r#"{"weekday": [0], "time": ["bogus"]}"#).matches(&at(1, 0, 0, 0)));
        assert!(!sched("{}").matches(&at(1, 0, 0, 0)));
    }

    #[tokio::test]
    async fn ticks_once_per_second() {
        let mut s = Scheduler::new(Config {
            second: (0..60).collect(),
            ..Default::default()
        });
        let a = s.tick().await;
        let b = s.tick().await;
        assert!(b.timestamp() > a.timestamp());
    }
}
