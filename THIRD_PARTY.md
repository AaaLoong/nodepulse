# Third-party software and source provenance

NodePulse's original application code and access analytics service are distributed under GPL-3.0 (see LICENSE). Third-party works retain their own copyright and license terms. No upstream copyright notices are removed.

| Component | Source / pinned revision | License / notice |
|---|---|---|
| Access analytics integration | Adapted from the GPLv3 3x-ui access analytics implementation; upstream panel base 3x-ui v3.11.0, with NodePulse identity filtering and live connection changes | access-analytics/LICENSE |
| Xray-core | XTLS/Xray-core v26.7.28, commit 5ca6f4b7d4dc20a881d4330e498892697627ec0c; local dispatcher patch and collector in scripts/access-core | licenses/Xray-MPL-2.0.txt; corresponding patched source archive attached to each release |
| Hysteria | HyNetworks/hysteria app/v2.14.0, commit c2b181e0b0e72b077e4b0b7297735af14d1f9929 | licenses/Hysteria-MIT.txt |
| ProxyLite rule snapshot | blackmatrix7/ios_rule_script; assets/ProxyLite-blackmatrix7.list retains author/repository/date headers | licenses/ProxyLite-GPL-2.0.txt |
| Application classification rules | v2fly/domain-list-community; source revision embedded in application_rules.json | access-analytics/internal/accessanalytics/LICENSE.domain-list-community |
| IP2Region reader | lionsoul2014/ip2region; source reference preserved in accessgeo/geo.go | access-analytics/internal/accessgeo/LICENSE.ip2region |

The binary package includes generated dependency license notices and declared license metadata for Rust, frontend npm packages and Go modules under licenses/dependencies. Cargo.lock, frontend/package-lock.json and access-analytics/go.sum pin application dependencies.

The custom Xray source archive contains the exact upstream source plus the published dispatcher patch and collector used by the release build. The Hysteria binary is the unmodified upstream release with a pinned SHA256. Obtain its source at the pinned upstream tag. Third-party source trees, license notices and corresponding-source assets must remain available when redistributing releases.

GeoIP database files are not bundled; IP geolocation displays as unavailable unless the administrator supplies compatible licensed data. No production database, certificates, private keys, credentials, logs or user information are included.
