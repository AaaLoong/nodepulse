use serde_json::Value;
use serde_yaml::{Mapping, Value as Yaml};

use crate::validate::ValidationError;

const MIN_MBPS: f64 = 0.524288; // Hysteria requires at least 65536 bytes/s.
const MAX_MBPS: f64 = 1_000_000.0;

pub struct Hy2Congestion {
    mode: String,
    profile: String,
    upload_bps: u64,
    download_bps: u64,
}

impl Hy2Congestion {
    pub fn parse(settings: &Value) -> Result<Self, ValidationError> {
        if !settings.is_object() {
            return Err(ValidationError::bad_request(
                "INVALID_SETTINGS", "settings", "入站协议参数必须为 JSON 对象",
            ));
        }
        let choice = |key: &str, default: &str, allowed: &[&str]| {
            let value = match settings.get(key) {
                None => default,
                Some(value) => value.as_str().unwrap_or(""),
            };
            if !allowed.contains(&value) {
                return Err(ValidationError::bad_request(
                    "INVALID_HY2_CONGESTION", &format!("settings.{key}"),
                    format!("{key} 必须为 {}", allowed.join(" / ")),
                ));
            }
            Ok(value.to_string())
        };
        let bandwidth = |key: &str| {
            let value = match settings.get(key) {
                None => Some(0.0),
                Some(value) => value.as_f64(),
            };
            let value = value.filter(|v| v.is_finite() && *v >= 0.0 && *v <= MAX_MBPS
                && (*v == 0.0 || *v >= MIN_MBPS)).ok_or_else(|| {
                    ValidationError::bad_request(
                        "INVALID_HY2_BANDWIDTH", &format!("settings.{key}"),
                        "Brutal 带宽必须为数字：0 表示不限，非零范围为 0.524288–1000000 Mbps",
                    )
                })?;
            // Native unit strings accept integers only. Convert decimal Mbps to integer bps.
            Ok((value * 1_000_000.0).round() as u64)
        };
        Ok(Self {
            mode: choice("congestion_control", "auto", &["auto", "bbr", "reno", "brutal"] )?,
            profile: choice("bbr_profile", "standard", &["standard", "conservative", "aggressive"] )?,
            upload_bps: bandwidth("brutal_up_mbps")?,
            download_bps: bandwidth("brutal_down_mbps")?,
        })
    }

    pub fn apply(&self, doc: &mut Mapping) {
        if self.mode == "auto" {
            return; // Preserve the native defaults and byte-for-byte legacy rendering.
        }
        let mut congestion = Mapping::new();
        let algorithm = if self.mode == "reno" { "reno" } else { "bbr" };
        congestion.insert("type".into(), algorithm.into());
        if algorithm == "bbr" {
            congestion.insert("bbrProfile".into(), self.profile.clone().into());
        }
        doc.insert("congestion".into(), Yaml::Mapping(congestion));
        let brutal = self.mode == "brutal";
        doc.insert("ignoreClientBandwidth".into(), Yaml::Bool(!brutal));
        if brutal {
            let mut bandwidth = Mapping::new();
            // Native directions are server-relative; the form is client-relative.
            bandwidth.insert("up".into(), format!("{} bps", self.download_bps).into());
            bandwidth.insert("down".into(), format!("{} bps", self.upload_bps).into());
            doc.insert("bandwidth".into(), Yaml::Mapping(bandwidth));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rendered(settings: Value) -> Yaml {
        let mut doc = Mapping::new();
        Hy2Congestion::parse(&settings).unwrap().apply(&mut doc);
        Yaml::Mapping(doc)
    }

    #[test]
    fn hy2_congestion_defaults_and_modes() {
        assert_eq!(rendered(json!({})), Yaml::Mapping(Mapping::new()));
        assert_eq!(rendered(json!({"congestion_control":"auto"})), rendered(json!({})));
        for profile in ["standard", "conservative", "aggressive"] {
            let doc = rendered(json!({"congestion_control":"bbr","bbr_profile":profile}));
            assert_eq!(doc["congestion"]["type"], "bbr");
            assert_eq!(doc["congestion"]["bbrProfile"], profile);
            assert_eq!(doc["ignoreClientBandwidth"], true);
            assert!(doc["bandwidth"].is_null());
        }
        let reno = rendered(json!({"congestion_control":"reno"}));
        assert_eq!(reno["congestion"]["type"], "reno");
        assert!(reno["congestion"]["bbrProfile"].is_null());
        assert_eq!(reno["ignoreClientBandwidth"], true);
    }

    #[test]
    fn hy2_congestion_brutal_directions_decimals_and_limits() {
        let doc = rendered(json!({"congestion_control":"brutal","brutal_up_mbps":5.4,"brutal_down_mbps":12.345678}));
        assert_eq!(doc["bandwidth"]["up"], "12345678 bps");
        assert_eq!(doc["bandwidth"]["down"], "5400000 bps");
        assert_eq!(doc["ignoreClientBandwidth"], false);
        assert_eq!(doc["congestion"]["type"], "bbr");
        for (mbps, bps) in [(0.0, "0 bps"), (MIN_MBPS, "524288 bps"), (MAX_MBPS, "1000000000000 bps")] {
            let doc = rendered(json!({"congestion_control":"brutal","brutal_up_mbps":mbps,"brutal_down_mbps":mbps}));
            assert_eq!(doc["bandwidth"]["up"], bps);
            assert_eq!(doc["bandwidth"]["down"], bps);
        }
    }

    #[test]
    fn hy2_congestion_rejects_invalid_types_choices_and_ranges() {
        for settings in [json!(null), json!([]), json!({"congestion_control":"cubic"}),
            json!({"congestion_control":null}), json!({"congestion_control":1}),
            json!({"bbr_profile":"invalid"}), json!({"bbr_profile":false})] {
            assert!(Hy2Congestion::parse(&settings).is_err());
        }
        for key in ["brutal_up_mbps", "brutal_down_mbps"] {
            for value in [json!(-1), json!(0.524287), json!(0.0000001), json!(1e20), json!("5.4"), json!(null), json!(true)] {
                let error = Hy2Congestion::parse(&json!({key:value})).err().unwrap();
                assert_eq!(error.code, "INVALID_HY2_BANDWIDTH");
                assert_eq!(error.field, format!("settings.{key}"));
            }
        }
    }
}
