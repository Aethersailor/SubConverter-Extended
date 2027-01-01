use std::cmp::Reverse;

use http::HeaderMap;
use sce_config::Settings;
use serde_json::{Value, json};

use crate::model::{COUNTRIES, Count, Dashboard, GEO_COUNT, REGIONS, Totals};

const fn letters(a: u8, b: u8) -> u16 {
    (a - b'A') as u16 * 26 + (b - b'A') as u16
}
const ZZ: u16 = letters(b'Z', b'Z');
const CN: u16 = letters(b'C', b'N');
const HK: u16 = letters(b'H', b'K');
const MO: u16 = letters(b'M', b'O');
const TW: u16 = letters(b'T', b'W');
const T1: u16 = 26 * 26;

pub struct GeoHeaders {
    countries: Vec<String>,
    regions: Vec<String>,
}

fn country(code: &str) -> Option<u16> {
    let [a, b] = code.trim_ascii().as_bytes() else {
        return None;
    };
    let (a, b) = (a.to_ascii_uppercase(), b.to_ascii_uppercase());
    match (a, b) {
        (b'T', b'1') => Some(T1),
        (b'A'..=b'Z', b'A'..=b'Z') => Some(letters(a, b)),
        _ => None,
    }
}

fn region(code: &str) -> Option<u16> {
    let code = code.trim_ascii();
    let suffix = match code.as_bytes() {
        [b'c' | b'C', b'n' | b'N', b'-' | b'_', _, _] => &code[3..],
        [_, _] => code,
        _ => return None,
    };
    REGIONS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(suffix))
        .map(|i| COUNTRIES + i as u16)
}

impl GeoHeaders {
    pub fn new(settings: &Settings) -> Self {
        let countries = if settings
            .statistics_geo_provider
            .eq_ignore_ascii_case("none")
        {
            vec![]
        } else {
            settings.statistics_country_headers.clone()
        };
        Self {
            countries,
            regions: settings.statistics_china_region_headers.clone(),
        }
    }

    pub fn lookup(&self, headers: &HeaderMap) -> (u16, Option<u16>) {
        let value = |name: &String| headers.get(name).and_then(|v| v.to_str().ok());
        let id = self
            .countries
            .iter()
            .filter_map(value)
            .filter_map(country)
            .find(|&id| id != ZZ)
            .unwrap_or(ZZ);
        let subdivision = match id {
            CN => self
                .regions
                .iter()
                .filter_map(value)
                .find_map(region)
                .or(Some(GEO_COUNT - 1)),
            HK => region("HK"),
            MO => region("MO"),
            TW => region("TW"),
            _ => None,
        };
        (id, subdivision)
    }
}

fn geo_code(id: u16) -> String {
    match id {
        T1 => "T1".into(),
        COUNTRIES.. => format!("CN-{}", REGIONS[(id - COUNTRIES) as usize]),
        _ => format!(
            "{}{}",
            char::from(b'A' + (id / 26) as u8),
            char::from(b'A' + (id % 26) as u8)
        ),
    }
}

fn ranking(window: &Totals, subdivisions: bool) -> Value {
    let mut entries: Vec<_> = window
        .geo
        .iter()
        .filter(|&(id, count)| (*id >= COUNTRIES) == subdivisions && *count != Count::default())
        .map(|(&id, &count)| (Reverse(count), geo_code(id)))
        .collect();
    entries.sort_unstable();
    Value::Array(entries.into_iter().map(|(Reverse(count), code)| json!({
        "code": code, "subscription_requests": count.requests, "rule_conversions": count.rules
    })).collect())
}

impl Dashboard {
    pub fn data(self) -> Value {
        let names = [
            "startup",
            "hour",
            "day",
            "seven_days",
            "thirty_days",
            "half_year",
            "year",
            "lifetime",
        ];
        let mut windows = json!({});
        let mut countries = json!({});
        let mut regions = json!({});
        for (name, window) in names.into_iter().zip(&self.windows) {
            windows[name] = json!({
                "subscription_requests": window.count.requests, "rule_conversions": window.count.rules,
            });
            countries[name] = ranking(window, false);
            regions[name] = ranking(window, true);
        }
        let series: Vec<_> = self.series.into_iter().map(|(time, count)| json!({
            "time": time, "subscription_requests": count.requests, "rule_conversions": count.rules
        })).collect();
        let mut data = json!({
            "enabled": true,
            "generated_at": self.now,
            "started_at": self.started,
            "revision": self.revision,
            "runtime": {
                "first_started_at": self.runtime.first_start,
                "started_at": self.started,
                "uptime_seconds": (self.now - self.started).max(0),
                "total_runtime_seconds": self.runtime.elapsed,
                "launch_count": self.runtime.launches,
                "last_seen_at": self.runtime.seen,
                "last_stopped_at": self.runtime.stopped,
            }
        });
        data["windows"] = windows;
        data["country_windows"] = countries;
        data["countries"] = data["country_windows"]["lifetime"].clone();
        data["china_region_windows"] = regions;
        data["china_regions"] = data["china_region_windows"]["lifetime"].clone();
        data["series"] = Value::Array(series);
        data
    }
}
