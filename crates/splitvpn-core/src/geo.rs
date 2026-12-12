//! Exact VPN exit & origin geolocation using Cloudflare's `1.1.1.1/cdn-cgi/trace`
//! combined with an embedded offline IATA datacenter & ISO-3166 country table.
//!
//! Zero API keys, zero third-party trackers, $0 cost, works for both Free WARP
//! and any custom WireGuard `.conf` server.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceInfo {
    pub ip: String,
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub colo: Option<String>,
    /// Fixed-point `(lat * 100, lon * 100)` for exact `Eq` + compact JSON.
    pub coords_e2: Option<(i32, i32)>,
}

impl TraceInfo {
    pub fn from_coords(
        ip: String,
        country_code: String,
        country_name: String,
        city: Option<String>,
        colo: Option<String>,
        coords: Option<(f32, f32)>,
    ) -> Self {
        Self {
            ip,
            country_code,
            country_name,
            city,
            colo,
            coords_e2: coords.map(|(la, lo)| ((la * 100.0).round() as i32, (lo * 100.0).round() as i32)),
        }
    }

    pub fn coords(&self) -> Option<(f32, f32)> {
        self.coords_e2.map(|(la, lo)| (la as f32 / 100.0, lo as f32 / 100.0))
    }

    pub fn display_place(&self) -> String {
        match (&self.city, &self.colo) {
            (Some(city), Some(colo)) if city != &self.country_name => {
                format!("{city}, {} ({colo})", self.country_name)
            }
            (Some(city), _) if city != &self.country_name => {
                format!("{city}, {}", self.country_name)
            }
            (_, Some(colo)) => format!("{} ({colo})", self.country_name),
            _ => self.country_name.clone(),
        }
    }
}

/// Fetch `https://1.1.1.1/cdn-cgi/trace` once with a tight timeout.
/// When called while `Engine`'s in-tunnel probe flag is armed, this routes
/// straight through the active WireGuard tunnel; otherwise it runs direct.
pub fn fetch_cloudflare_trace(timeout: Duration) -> Result<TraceInfo> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let body = agent
        .get("https://1.1.1.1/cdn-cgi/trace")
        .call()
        .context("could not reach 1.1.1.1/cdn-cgi/trace")?
        .into_string()
        .context("invalid response body from trace endpoint")?;
    parse_cloudflare_trace(&body).context("trace response missing ip or loc")
}

/// Parse key=value lines returned by Cloudflare `/cdn-cgi/trace`.
pub fn parse_cloudflare_trace(body: &str) -> Option<TraceInfo> {
    let mut ip: Option<String> = None;
    let mut loc: Option<String> = None;
    let mut colo: Option<String> = None;

    for line in body.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "ip" => ip = Some(val.to_string()),
            "loc" => loc = Some(val.to_ascii_uppercase()),
            "colo" => colo = Some(val.to_ascii_uppercase()),
            _ => {}
        }
    }

    let ip = ip?;
    let iata_hit = colo.as_deref().and_then(lookup_iata);
    let country_code = loc
        .or_else(|| iata_hit.map(|e| e.country_code.to_string()))
        .unwrap_or_else(|| "??".into());
    let country_name = country_name_for_code(&country_code)
        .or_else(|| iata_hit.map(|e| e.country_name))
        .unwrap_or("Unknown country")
        .to_string();

    // Only trust IATA city/coords if the datacenter country matches `loc` (or `loc` was unknown),
    // preventing false city pins when an Anycast exit serves a neighboring country's IP.
    let (city, coords) = match iata_hit {
        Some(e) if country_code == "??" || e.country_code.eq_ignore_ascii_case(&country_code) => {
            (Some(e.city.to_string()), Some((e.lat, e.lon)))
        }
        Some(e) => (
            Some(format!("via {} edge", e.city)),
            country_centroid(&country_code).or(Some((e.lat, e.lon))),
        ),
        None => (None, country_centroid(&country_code)),
    };

    Some(TraceInfo::from_coords(ip, country_code, country_name, city, colo, coords))
}

/// Great-circle Haversine distance in kilometers between two `(lat, lon)` points.
pub fn haversine_km(a: (f32, f32), b: (f32, f32)) -> u32 {
    let r = 6371.0_f64;
    let lat1 = (a.0 as f64).to_radians();
    let lat2 = (b.0 as f64).to_radians();
    let dlat = lat2 - lat1;
    let dlon = ((b.1 - a.1) as f64).to_radians();
    let h = (dlat * 0.5).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon * 0.5).sin().powi(2);
    let c = 2.0 * h.sqrt().min(1.0).asin();
    (r * c).round() as u32
}

#[derive(Clone, Copy)]
pub struct IataEntry {
    pub code: &'static str,
    pub city: &'static str,
    pub country_code: &'static str,
    pub country_name: &'static str,
    pub lat: f32,
    pub lon: f32,
}

pub fn lookup_iata(code: &str) -> Option<&'static IataEntry> {
    IATA_COLOS.iter().find(|e| e.code.eq_ignore_ascii_case(code))
}

/// Fallback country-level centroid `(lat, lon)` when an IATA code is unlisted.
pub fn country_centroid(code: &str) -> Option<(f32, f32)> {
    IATA_COLOS
        .iter()
        .find(|e| e.country_code.eq_ignore_ascii_case(code))
        .map(|e| (e.lat, e.lon))
}

pub fn country_name_for_code(code: &str) -> Option<&'static str> {
    ISO_COUNTRIES
        .iter()
        .find(|(c, _)| c.eq_ignore_ascii_case(code))
        .map(|(_, name)| *name)
}

/// Global Cloudflare & major VPN PoP IATA datacenter lookup table (offline).
pub const IATA_COLOS: &[IataEntry] = &[
    // Middle East & Africa
    IataEntry { code: "DXB", city: "Dubai", country_code: "AE", country_name: "United Arab Emirates", lat: 25.25, lon: 55.36 },
    IataEntry { code: "AUH", city: "Abu Dhabi", country_code: "AE", country_name: "United Arab Emirates", lat: 24.45, lon: 54.65 },
    IataEntry { code: "FJR", city: "Fujairah", country_code: "AE", country_name: "United Arab Emirates", lat: 25.12, lon: 56.33 },
    IataEntry { code: "DOH", city: "Doha", country_code: "QA", country_name: "Qatar", lat: 25.29, lon: 51.53 },
    IataEntry { code: "BAH", city: "Manama", country_code: "BH", country_name: "Bahrain", lat: 26.23, lon: 50.59 },
    IataEntry { code: "RUH", city: "Riyadh", country_code: "SA", country_name: "Saudi Arabia", lat: 24.71, lon: 46.68 },
    IataEntry { code: "JED", city: "Jeddah", country_code: "SA", country_name: "Saudi Arabia", lat: 21.49, lon: 39.19 },
    IataEntry { code: "DMM", city: "Dammam", country_code: "SA", country_name: "Saudi Arabia", lat: 26.43, lon: 50.10 },
    IataEntry { code: "KWI", city: "Kuwait City", country_code: "KW", country_name: "Kuwait", lat: 29.38, lon: 47.98 },
    IataEntry { code: "MCT", city: "Muscat", country_code: "OM", country_name: "Oman", lat: 23.59, lon: 58.38 },
    IataEntry { code: "AMM", city: "Amman", country_code: "JO", country_name: "Jordan", lat: 31.95, lon: 35.91 },
    IataEntry { code: "BEY", city: "Beirut", country_code: "LB", country_name: "Lebanon", lat: 33.89, lon: 35.50 },
    IataEntry { code: "TLV", city: "Tel Aviv", country_code: "IL", country_name: "Israel", lat: 32.09, lon: 34.78 },
    IataEntry { code: "CAI", city: "Cairo", country_code: "EG", country_name: "Egypt", lat: 30.04, lon: 31.24 },
    IataEntry { code: "BGW", city: "Baghdad", country_code: "IQ", country_name: "Iraq", lat: 33.31, lon: 44.37 },
    IataEntry { code: "JNB", city: "Johannesburg", country_code: "ZA", country_name: "South Africa", lat: -26.20, lon: 28.05 },
    IataEntry { code: "CPT", city: "Cape Town", country_code: "ZA", country_name: "South Africa", lat: -33.92, lon: 18.42 },
    IataEntry { code: "DUR", city: "Durban", country_code: "ZA", country_name: "South Africa", lat: -29.86, lon: 31.02 },
    IataEntry { code: "LOS", city: "Lagos", country_code: "NG", country_name: "Nigeria", lat: 6.52, lon: 3.38 },
    IataEntry { code: "NBO", city: "Nairobi", country_code: "KE", country_name: "Kenya", lat: -1.29, lon: 36.82 },
    IataEntry { code: "CMN", city: "Casablanca", country_code: "MA", country_name: "Morocco", lat: 33.57, lon: -7.59 },
    IataEntry { code: "ALG", city: "Algiers", country_code: "DZ", country_name: "Algeria", lat: 36.75, lon: 3.06 },
    IataEntry { code: "TUN", city: "Tunis", country_code: "TN", country_name: "Tunisia", lat: 36.81, lon: 10.18 },
    IataEntry { code: "ACC", city: "Accra", country_code: "GH", country_name: "Ghana", lat: 5.60, lon: -0.19 },

    // Europe
    IataEntry { code: "FRA", city: "Frankfurt", country_code: "DE", country_name: "Germany", lat: 50.11, lon: 8.68 },
    IataEntry { code: "MUC", city: "Munich", country_code: "DE", country_name: "Germany", lat: 48.14, lon: 11.58 },
    IataEntry { code: "DUS", city: "Dusseldorf", country_code: "DE", country_name: "Germany", lat: 51.23, lon: 6.77 },
    IataEntry { code: "HAM", city: "Hamburg", country_code: "DE", country_name: "Germany", lat: 53.55, lon: 9.99 },
    IataEntry { code: "BER", city: "Berlin", country_code: "DE", country_name: "Germany", lat: 52.52, lon: 13.40 },
    IataEntry { code: "TXL", city: "Berlin", country_code: "DE", country_name: "Germany", lat: 52.52, lon: 13.40 },
    IataEntry { code: "STR", city: "Stuttgart", country_code: "DE", country_name: "Germany", lat: 48.78, lon: 9.18 },
    IataEntry { code: "AMS", city: "Amsterdam", country_code: "NL", country_name: "Netherlands", lat: 52.37, lon: 4.90 },
    IataEntry { code: "LHR", city: "London", country_code: "GB", country_name: "United Kingdom", lat: 51.51, lon: -0.13 },
    IataEntry { code: "MAN", city: "Manchester", country_code: "GB", country_name: "United Kingdom", lat: 53.48, lon: -2.24 },
    IataEntry { code: "EDI", city: "Edinburgh", country_code: "GB", country_name: "United Kingdom", lat: 55.95, lon: -3.19 },
    IataEntry { code: "CDG", city: "Paris", country_code: "FR", country_name: "France", lat: 48.86, lon: 2.35 },
    IataEntry { code: "MRS", city: "Marseille", country_code: "FR", country_name: "France", lat: 43.30, lon: 5.37 },
    IataEntry { code: "LYS", city: "Lyon", country_code: "FR", country_name: "France", lat: 45.76, lon: 4.84 },
    IataEntry { code: "ZRH", city: "Zurich", country_code: "CH", country_name: "Switzerland", lat: 47.37, lon: 8.54 },
    IataEntry { code: "GVA", city: "Geneva", country_code: "CH", country_name: "Switzerland", lat: 46.20, lon: 6.14 },
    IataEntry { code: "MXP", city: "Milan", country_code: "IT", country_name: "Italy", lat: 45.46, lon: 9.19 },
    IataEntry { code: "FCO", city: "Rome", country_code: "IT", country_name: "Italy", lat: 41.90, lon: 12.50 },
    IataEntry { code: "PMO", city: "Palermo", country_code: "IT", country_name: "Italy", lat: 38.12, lon: 13.36 },
    IataEntry { code: "MAD", city: "Madrid", country_code: "ES", country_name: "Spain", lat: 40.42, lon: -3.70 },
    IataEntry { code: "BCN", city: "Barcelona", country_code: "ES", country_name: "Spain", lat: 41.39, lon: 2.17 },
    IataEntry { code: "LIS", city: "Lisbon", country_code: "PT", country_name: "Portugal", lat: 38.72, lon: -9.14 },
    IataEntry { code: "DUB", city: "Dublin", country_code: "IE", country_name: "Ireland", lat: 53.35, lon: -6.26 },
    IataEntry { code: "BRU", city: "Brussels", country_code: "BE", country_name: "Belgium", lat: 50.85, lon: 4.35 },
    IataEntry { code: "LUX", city: "Luxembourg", country_code: "LU", country_name: "Luxembourg", lat: 49.61, lon: 6.13 },
    IataEntry { code: "VIE", city: "Vienna", country_code: "AT", country_name: "Austria", lat: 48.21, lon: 16.37 },
    IataEntry { code: "WAW", city: "Warsaw", country_code: "PL", country_name: "Poland", lat: 52.23, lon: 21.01 },
    IataEntry { code: "PRG", city: "Prague", country_code: "CZ", country_name: "Czechia", lat: 50.08, lon: 14.44 },
    IataEntry { code: "BUD", city: "Budapest", country_code: "HU", country_name: "Hungary", lat: 47.50, lon: 19.04 },
    IataEntry { code: "OTP", city: "Bucharest", country_code: "RO", country_name: "Romania", lat: 44.43, lon: 26.10 },
    IataEntry { code: "SOF", city: "Sofia", country_code: "BG", country_name: "Bulgaria", lat: 42.70, lon: 23.32 },
    IataEntry { code: "ATH", city: "Athens", country_code: "GR", country_name: "Greece", lat: 37.98, lon: 23.73 },
    IataEntry { code: "SKG", city: "Thessaloniki", country_code: "GR", country_name: "Greece", lat: 40.64, lon: 22.94 },
    IataEntry { code: "IST", city: "Istanbul", country_code: "TR", country_name: "Turkey", lat: 41.01, lon: 28.98 },
    IataEntry { code: "ARN", city: "Stockholm", country_code: "SE", country_name: "Sweden", lat: 59.33, lon: 18.07 },
    IataEntry { code: "GOT", city: "Gothenburg", country_code: "SE", country_name: "Sweden", lat: 57.71, lon: 11.97 },
    IataEntry { code: "OSL", city: "Oslo", country_code: "NO", country_name: "Norway", lat: 59.91, lon: 10.75 },
    IataEntry { code: "CPH", city: "Copenhagen", country_code: "DK", country_name: "Denmark", lat: 55.68, lon: 12.57 },
    IataEntry { code: "HEL", city: "Helsinki", country_code: "FI", country_name: "Finland", lat: 60.17, lon: 24.94 },
    IataEntry { code: "KEF", city: "Reykjavik", country_code: "IS", country_name: "Iceland", lat: 64.15, lon: -21.94 },
    IataEntry { code: "TLL", city: "Tallinn", country_code: "EE", country_name: "Estonia", lat: 59.44, lon: 24.75 },
    IataEntry { code: "RIX", city: "Riga", country_code: "LV", country_name: "Latvia", lat: 56.95, lon: 24.11 },
    IataEntry { code: "VNO", city: "Vilnius", country_code: "LT", country_name: "Lithuania", lat: 54.69, lon: 25.28 },
    IataEntry { code: "ZAG", city: "Zagreb", country_code: "HR", country_name: "Croatia", lat: 45.81, lon: 15.98 },
    IataEntry { code: "BEG", city: "Belgrade", country_code: "RS", country_name: "Serbia", lat: 44.79, lon: 20.45 },
    IataEntry { code: "KBP", city: "Kyiv", country_code: "UA", country_name: "Ukraine", lat: 50.45, lon: 30.52 },
    IataEntry { code: "LCA", city: "Larnaca", country_code: "CY", country_name: "Cyprus", lat: 34.92, lon: 33.62 },
    IataEntry { code: "TBS", city: "Tbilisi", country_code: "GE", country_name: "Georgia", lat: 41.72, lon: 44.79 },
    IataEntry { code: "GYD", city: "Baku", country_code: "AZ", country_name: "Azerbaijan", lat: 40.41, lon: 49.87 },
    IataEntry { code: "EVN", city: "Yerevan", country_code: "AM", country_name: "Armenia", lat: 40.18, lon: 44.51 },

    // North America
    IataEntry { code: "IAD", city: "Ashburn", country_code: "US", country_name: "United States", lat: 39.04, lon: -77.49 },
    IataEntry { code: "EWR", city: "Newark", country_code: "US", country_name: "United States", lat: 40.74, lon: -74.17 },
    IataEntry { code: "JFK", city: "New York", country_code: "US", country_name: "United States", lat: 40.71, lon: -74.01 },
    IataEntry { code: "BOS", city: "Boston", country_code: "US", country_name: "United States", lat: 42.36, lon: -71.06 },
    IataEntry { code: "PHL", city: "Philadelphia", country_code: "US", country_name: "United States", lat: 39.95, lon: -75.17 },
    IataEntry { code: "ORD", city: "Chicago", country_code: "US", country_name: "United States", lat: 41.88, lon: -87.63 },
    IataEntry { code: "DTW", city: "Detroit", country_code: "US", country_name: "United States", lat: 42.33, lon: -83.05 },
    IataEntry { code: "MSP", city: "Minneapolis", country_code: "US", country_name: "United States", lat: 44.98, lon: -93.27 },
    IataEntry { code: "ATL", city: "Atlanta", country_code: "US", country_name: "United States", lat: 33.75, lon: -84.39 },
    IataEntry { code: "MIA", city: "Miami", country_code: "US", country_name: "United States", lat: 25.76, lon: -80.19 },
    IataEntry { code: "TPA", city: "Tampa", country_code: "US", country_name: "United States", lat: 27.95, lon: -82.46 },
    IataEntry { code: "CLT", city: "Charlotte", country_code: "US", country_name: "United States", lat: 35.23, lon: -80.84 },
    IataEntry { code: "DFW", city: "Dallas", country_code: "US", country_name: "United States", lat: 32.78, lon: -96.80 },
    IataEntry { code: "IAH", city: "Houston", country_code: "US", country_name: "United States", lat: 29.76, lon: -95.37 },
    IataEntry { code: "DEN", city: "Denver", country_code: "US", country_name: "United States", lat: 39.74, lon: -104.99 },
    IataEntry { code: "SLC", city: "Salt Lake City", country_code: "US", country_name: "United States", lat: 40.76, lon: -111.89 },
    IataEntry { code: "PHX", city: "Phoenix", country_code: "US", country_name: "United States", lat: 33.45, lon: -112.07 },
    IataEntry { code: "LAS", city: "Las Vegas", country_code: "US", country_name: "United States", lat: 36.17, lon: -115.14 },
    IataEntry { code: "LAX", city: "Los Angeles", country_code: "US", country_name: "United States", lat: 34.05, lon: -118.24 },
    IataEntry { code: "SAN", city: "San Diego", country_code: "US", country_name: "United States", lat: 32.72, lon: -117.16 },
    IataEntry { code: "SJC", city: "San Jose", country_code: "US", country_name: "United States", lat: 37.34, lon: -121.89 },
    IataEntry { code: "SFO", city: "San Francisco", country_code: "US", country_name: "United States", lat: 37.77, lon: -122.42 },
    IataEntry { code: "SEA", city: "Seattle", country_code: "US", country_name: "United States", lat: 47.61, lon: -122.33 },
    IataEntry { code: "PDX", city: "Portland", country_code: "US", country_name: "United States", lat: 45.52, lon: -122.68 },
    IataEntry { code: "HNL", city: "Honolulu", country_code: "US", country_name: "United States", lat: 21.31, lon: -157.86 },
    IataEntry { code: "YYZ", city: "Toronto", country_code: "CA", country_name: "Canada", lat: 43.65, lon: -79.38 },
    IataEntry { code: "YUL", city: "Montreal", country_code: "CA", country_name: "Canada", lat: 45.50, lon: -73.57 },
    IataEntry { code: "YVR", city: "Vancouver", country_code: "CA", country_name: "Canada", lat: 49.28, lon: -123.12 },
    IataEntry { code: "YYC", city: "Calgary", country_code: "CA", country_name: "Canada", lat: 51.05, lon: -114.07 },
    IataEntry { code: "MEX", city: "Mexico City", country_code: "MX", country_name: "Mexico", lat: 19.43, lon: -99.13 },
    IataEntry { code: "QRO", city: "Queretaro", country_code: "MX", country_name: "Mexico", lat: 20.59, lon: -100.39 },
    IataEntry { code: "GDL", city: "Guadalajara", country_code: "MX", country_name: "Mexico", lat: 20.66, lon: -103.35 },

    // South America
    IataEntry { code: "GRU", city: "Sao Paulo", country_code: "BR", country_name: "Brazil", lat: -23.55, lon: -46.63 },
    IataEntry { code: "GIG", city: "Rio de Janeiro", country_code: "BR", country_name: "Brazil", lat: -22.91, lon: -43.17 },
    IataEntry { code: "FOR", city: "Fortaleza", country_code: "BR", country_name: "Brazil", lat: -3.72, lon: -38.54 },
    IataEntry { code: "EZE", city: "Buenos Aires", country_code: "AR", country_name: "Argentina", lat: -34.60, lon: -58.38 },
    IataEntry { code: "SCL", city: "Santiago", country_code: "CL", country_name: "Chile", lat: -33.45, lon: -70.67 },
    IataEntry { code: "BOG", city: "Bogota", country_code: "CO", country_name: "Colombia", lat: 4.71, lon: -74.07 },
    IataEntry { code: "LIM", city: "Lima", country_code: "PE", country_name: "Peru", lat: -12.05, lon: -77.04 },
    IataEntry { code: "PTY", city: "Panama City", country_code: "PA", country_name: "Panama", lat: 8.98, lon: -79.52 },

    // Asia-Pacific & Oceania
    IataEntry { code: "SIN", city: "Singapore", country_code: "SG", country_name: "Singapore", lat: 1.35, lon: 103.82 },
    IataEntry { code: "HKG", city: "Hong Kong", country_code: "HK", country_name: "Hong Kong", lat: 22.32, lon: 114.17 },
    IataEntry { code: "NRT", city: "Tokyo", country_code: "JP", country_name: "Japan", lat: 35.68, lon: 139.69 },
    IataEntry { code: "HND", city: "Tokyo", country_code: "JP", country_name: "Japan", lat: 35.68, lon: 139.69 },
    IataEntry { code: "KIX", city: "Osaka", country_code: "JP", country_name: "Japan", lat: 34.69, lon: 135.50 },
    IataEntry { code: "FUK", city: "Fukuoka", country_code: "JP", country_name: "Japan", lat: 33.59, lon: 130.40 },
    IataEntry { code: "ICN", city: "Seoul", country_code: "KR", country_name: "South Korea", lat: 37.57, lon: 126.98 },
    IataEntry { code: "TPE", city: "Taipei", country_code: "TW", country_name: "Taiwan", lat: 25.03, lon: 121.57 },
    IataEntry { code: "BOM", city: "Mumbai", country_code: "IN", country_name: "India", lat: 19.08, lon: 72.88 },
    IataEntry { code: "DEL", city: "New Delhi", country_code: "IN", country_name: "India", lat: 28.61, lon: 77.21 },
    IataEntry { code: "BLR", city: "Bengaluru", country_code: "IN", country_name: "India", lat: 12.97, lon: 77.59 },
    IataEntry { code: "MAA", city: "Chennai", country_code: "IN", country_name: "India", lat: 13.08, lon: 80.27 },
    IataEntry { code: "HYD", city: "Hyderabad", country_code: "IN", country_name: "India", lat: 17.39, lon: 78.49 },
    IataEntry { code: "CCU", city: "Kolkata", country_code: "IN", country_name: "India", lat: 22.57, lon: 88.36 },
    IataEntry { code: "KHI", city: "Karachi", country_code: "PK", country_name: "Pakistan", lat: 24.86, lon: 67.00 },
    IataEntry { code: "LHE", city: "Lahore", country_code: "PK", country_name: "Pakistan", lat: 31.52, lon: 74.36 },
    IataEntry { code: "ISB", city: "Islamabad", country_code: "PK", country_name: "Pakistan", lat: 33.68, lon: 73.05 },
    IataEntry { code: "DAC", city: "Dhaka", country_code: "BD", country_name: "Bangladesh", lat: 23.81, lon: 90.41 },
    IataEntry { code: "CMB", city: "Colombo", country_code: "LK", country_name: "Sri Lanka", lat: 6.93, lon: 79.86 },
    IataEntry { code: "BKK", city: "Bangkok", country_code: "TH", country_name: "Thailand", lat: 13.76, lon: 100.50 },
    IataEntry { code: "KUL", city: "Kuala Lumpur", country_code: "MY", country_name: "Malaysia", lat: 3.14, lon: 101.69 },
    IataEntry { code: "CGK", city: "Jakarta", country_code: "ID", country_name: "Indonesia", lat: -6.21, lon: 106.85 },
    IataEntry { code: "MNL", city: "Manila", country_code: "PH", country_name: "Philippines", lat: 14.60, lon: 120.98 },
    IataEntry { code: "SGN", city: "Ho Chi Minh City", country_code: "VN", country_name: "Vietnam", lat: 10.82, lon: 106.63 },
    IataEntry { code: "HAN", city: "Hanoi", country_code: "VN", country_name: "Vietnam", lat: 21.03, lon: 105.85 },
    IataEntry { code: "ALA", city: "Almaty", country_code: "KZ", country_name: "Kazakhstan", lat: 43.24, lon: 76.89 },
    IataEntry { code: "SYD", city: "Sydney", country_code: "AU", country_name: "Australia", lat: -33.87, lon: 151.21 },
    IataEntry { code: "MEL", city: "Melbourne", country_code: "AU", country_name: "Australia", lat: -37.81, lon: 144.96 },
    IataEntry { code: "BNE", city: "Brisbane", country_code: "AU", country_name: "Australia", lat: -27.47, lon: 153.03 },
    IataEntry { code: "PER", city: "Perth", country_code: "AU", country_name: "Australia", lat: -31.95, lon: 115.86 },
    IataEntry { code: "ADL", city: "Adelaide", country_code: "AU", country_name: "Australia", lat: -34.93, lon: 138.60 },
    IataEntry { code: "AKL", city: "Auckland", country_code: "NZ", country_name: "New Zealand", lat: -36.85, lon: 174.76 },
];

pub const ISO_COUNTRIES: &[(&str, &str)] = &[
    ("AE", "United Arab Emirates"), ("AF", "Afghanistan"), ("AL", "Albania"), ("AM", "Armenia"),
    ("AO", "Angola"), ("AR", "Argentina"), ("AT", "Austria"), ("AU", "Australia"), ("AZ", "Azerbaijan"),
    ("BA", "Bosnia and Herzegovina"), ("BD", "Bangladesh"), ("BE", "Belgium"), ("BG", "Bulgaria"),
    ("BH", "Bahrain"), ("BO", "Bolivia"), ("BR", "Brazil"), ("BY", "Belarus"), ("CA", "Canada"),
    ("CH", "Switzerland"), ("CL", "Chile"), ("CM", "Cameroon"), ("CN", "China"), ("CO", "Colombia"),
    ("CR", "Costa Rica"), ("CU", "Cuba"), ("CY", "Cyprus"), ("CZ", "Czechia"), ("DE", "Germany"),
    ("DK", "Denmark"), ("DO", "Dominican Republic"), ("DZ", "Algeria"), ("EC", "Ecuador"),
    ("EE", "Estonia"), ("EG", "Egypt"), ("ES", "Spain"), ("ET", "Ethiopia"), ("FI", "Finland"),
    ("FR", "France"), ("GB", "United Kingdom"), ("GE", "Georgia"), ("GH", "Ghana"), ("GR", "Greece"),
    ("GT", "Guatemala"), ("HK", "Hong Kong"), ("HN", "Honduras"), ("HR", "Croatia"), ("HU", "Hungary"),
    ("ID", "Indonesia"), ("IE", "Ireland"), ("IL", "Israel"), ("IN", "India"), ("IQ", "Iraq"),
    ("IR", "Iran"), ("IS", "Iceland"), ("IT", "Italy"), ("JM", "Jamaica"), ("JO", "Jordan"),
    ("JP", "Japan"), ("KE", "Kenya"), ("KH", "Cambodia"), ("KR", "South Korea"), ("KW", "Kuwait"),
    ("KZ", "Kazakhstan"), ("LA", "Laos"), ("LB", "Lebanon"), ("LK", "Sri Lanka"), ("LT", "Lithuania"),
    ("LU", "Luxembourg"), ("LV", "Latvia"), ("LY", "Libya"), ("MA", "Morocco"), ("MD", "Moldova"),
    ("ME", "Montenegro"), ("MK", "North Macedonia"), ("MM", "Myanmar"), ("MN", "Mongolia"),
    ("MO", "Macau"), ("MT", "Malta"), ("MU", "Mauritius"), ("MX", "Mexico"), ("MY", "Malaysia"),
    ("NG", "Nigeria"), ("NI", "Nicaragua"), ("NL", "Netherlands"), ("NO", "Norway"), ("NP", "Nepal"),
    ("NZ", "New Zealand"), ("OM", "Oman"), ("PA", "Panama"), ("PE", "Peru"), ("PH", "Philippines"),
    ("PK", "Pakistan"), ("PL", "Poland"), ("PR", "Puerto Rico"), ("PT", "Portugal"), ("PY", "Paraguay"),
    ("QA", "Qatar"), ("RO", "Romania"), ("RS", "Serbia"), ("RU", "Russia"), ("SA", "Saudi Arabia"),
    ("SD", "Sudan"), ("SE", "Sweden"), ("SG", "Singapore"), ("SI", "Slovenia"), ("SK", "Slovakia"),
    ("SN", "Senegal"), ("SV", "El Salvador"), ("SY", "Syria"), ("TH", "Thailand"), ("TN", "Tunisia"),
    ("TR", "Turkey"), ("TW", "Taiwan"), ("TZ", "Tanzania"), ("UA", "Ukraine"), ("UG", "Uganda"),
    ("US", "United States"), ("UY", "Uruguay"), ("UZ", "Uzbekistan"), ("VE", "Venezuela"),
    ("VN", "Vietnam"), ("YE", "Yemen"), ("ZA", "South Africa"), ("ZM", "Zambia"), ("ZW", "Zimbabwe"),
];

/// Infer `(country_code, country_name)` from a WireGuard `.conf` filename
/// (e.g., `proton-nl-free.conf` -> `("NL", "Netherlands")`).
pub fn infer_country_from_profile_name(name: &str) -> Option<(&'static str, &'static str)> {
    let tokens: Vec<String> = name
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let has = |keys: &[&str]| tokens.iter().any(|t| keys.iter().any(|k| t == k));
    if has(&["ae", "uae", "dxb", "dubai", "auh", "abudhabi", "fjr"]) {
        Some(("AE", "United Arab Emirates"))
    } else if has(&["nl", "netherlands", "ams", "amsterdam"]) {
        Some(("NL", "Netherlands"))
    } else if has(&["de", "germany", "fra", "frankfurt", "ber", "muc"]) {
        Some(("DE", "Germany"))
    } else if has(&["us", "usa", "ny", "nyc", "lax", "mia", "ash", "iad", "chi", "ord"]) {
        Some(("US", "United States"))
    } else if has(&["uk", "gb", "lon", "london", "lhr", "man"]) {
        Some(("GB", "United Kingdom"))
    } else if has(&["jp", "japan", "tok", "tokyo", "nrt", "kix"]) {
        Some(("JP", "Japan"))
    } else if has(&["sg", "singapore", "sin"]) {
        Some(("SG", "Singapore"))
    } else if has(&["ch", "switzerland", "zrh", "zurich", "gva"]) {
        Some(("CH", "Switzerland"))
    } else if has(&["se", "sweden", "sto", "stockholm", "arn"]) {
        Some(("SE", "Sweden"))
    } else if has(&["fr", "france", "par", "paris", "cdg", "mrs"]) {
        Some(("FR", "France"))
    } else if has(&["ca", "canada", "tor", "toronto", "yyz", "yul", "yvr"]) {
        Some(("CA", "Canada"))
    } else if has(&["ro", "romania", "otp", "bucharest"]) {
        Some(("RO", "Romania"))
    } else if has(&["pl", "poland", "waw", "warsaw"]) {
        Some(("PL", "Poland"))
    } else if has(&["tr", "turkey", "ist", "istanbul"]) {
        Some(("TR", "Turkey"))
    } else if has(&["sa", "saudi", "ruh", "riyadh", "jed"]) {
        Some(("SA", "Saudi Arabia"))
    } else if has(&["au", "australia", "syd", "sydney", "mel"]) {
        Some(("AU", "Australia"))
    } else if has(&["it", "italy", "mxp", "milan", "fco", "rome"]) {
        Some(("IT", "Italy"))
    } else if has(&["es", "spain", "mad", "madrid", "bcn"]) {
        Some(("ES", "Spain"))
    } else if has(&["in", "india", "bom", "mumbai", "del", "blr"]) {
        Some(("IN", "India"))
    } else if has(&["kr", "korea", "icn", "seoul"]) {
        Some(("KR", "South Korea"))
    } else if has(&["br", "brazil", "gru", "saopaulo"]) {
        Some(("BR", "Brazil"))
    } else if has(&["no", "norway", "osl", "oslo"]) {
        Some(("NO", "Norway"))
    } else if has(&["fi", "finland", "hel", "helsinki"]) {
        Some(("FI", "Finland"))
    } else if has(&["ie", "ireland", "dub", "dublin"]) {
        Some(("IE", "Ireland"))
    } else if has(&["at", "austria", "vie", "vienna"]) {
        Some(("AT", "Austria"))
    } else {
        None
    }
}

/// Convenience validation helper ensuring parsed IP strings are sane and display-safe.
pub fn sanitize_ip(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || !s.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') {
        bail!("invalid IP address format");
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloudflare_trace_to_exact_city_country_and_coords() {
        let sample = "fl=21f42\nh=1.1.1.1\nip=104.28.218.187\nts=1734000000\ncolo=FRA\nloc=DE\nwarp=on\n";
        let info = parse_cloudflare_trace(sample).expect("valid trace");
        assert_eq!(info.ip, "104.28.218.187");
        assert_eq!(info.country_code, "DE");
        assert_eq!(info.country_name, "Germany");
        assert_eq!(info.city.as_deref(), Some("Frankfurt"));
        assert_eq!(info.colo.as_deref(), Some("FRA"));
        assert_eq!(info.display_place(), "Frankfurt, Germany (FRA)");
        assert!(info.coords().is_some());
    }

    #[test]
    fn handles_cross_border_anycast_colo_honestly() {
        let sample = "ip=104.28.10.2\ncolo=DXB\nloc=NL\n";
        let info = parse_cloudflare_trace(sample).expect("valid trace");
        assert_eq!(info.country_code, "NL");
        assert_eq!(info.country_name, "Netherlands");
        assert_eq!(info.city.as_deref(), Some("via Dubai edge"));
        // Coords anchor in Netherlands, not UAE!
        let (lat, lon) = info.coords().expect("country coords");
        assert!(lat > 50.0 && lon < 10.0);
    }

    #[test]
    fn haversine_computes_accurate_dubai_to_frankfurt_distance() {
        let d = haversine_km((25.25, 55.36), (50.11, 8.68));
        assert!((4700..=5000).contains(&d), "expected ~4845 km, got {d}");
    }

    #[test]
    fn infers_country_from_common_wireguard_profile_names() {
        assert_eq!(infer_country_from_profile_name("uae-dubai-01.conf"), Some(("AE", "United Arab Emirates")));
        assert_eq!(infer_country_from_profile_name("proton-free-nl.conf"), Some(("NL", "Netherlands")));
        assert_eq!(infer_country_from_profile_name("de-fra-wg.conf"), Some(("DE", "Germany")));
        assert_eq!(infer_country_from_profile_name("mullvad-jp-tok.conf"), Some(("JP", "Japan")));
        assert_eq!(infer_country_from_profile_name("my-home-vpn.conf"), None);
    }
}
