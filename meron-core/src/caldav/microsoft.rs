//! Microsoft Graph Calendar REST client (v1.0) for personal (MSA) and
//! enterprise (Microsoft 365 / Entra ID) accounts.
//!
//! Converts Graph JSON events to/from the RFC 5545 iCalendar representation
//! stored in `events.ics` so Meron's calendar views, reminders, invitations,
//! and conflict handling reuse one code path alongside CalDAV and Google.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use calcard::common::timezone::Tz;
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde_json::{Value, json};
use ureq::RequestExt as _;
use url::Url;

use super::ics::fold_into;
use super::{
    Calendar, CONNECT_TIMEOUT, MAX_BODY_BYTES, MAX_SYNC_PAGES, Object, PreconditionFailed,
    PropertyRefused, RateLimited, SyncTokenInvalid, Unreachable, Written, retry_after_seconds,
    unreachable,
};
use crate::proxy;
use crate::store::CalendarEvent;

pub const GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";
pub const GRAPH_CALENDARS_ROOT: &str = "https://graph.microsoft.com/v1.0/me/calendars";

const EVENT_SELECT: &str = "id,subject,body,location,start,end,isAllDay,type,seriesMasterId,iCalUId,recurrence,isReminderOn,reminderMinutesBeforeStart,responseStatus,attendees,organizer,isCancelled,originalStart";
const CALENDAR_SELECT: &str = "id,name,color,hexColor,canEdit,isDefaultCalendar,owner";
const PREFER_UTC_TEXT_PAGE: &str =
    "outlook.timezone=\"UTC\", outlook.body-content-type=\"text\", odata.maxpagesize=100";
const PREFER_UTC_TEXT: &str = "outlook.timezone=\"UTC\", outlook.body-content-type=\"text\"";

#[derive(Debug, Default)]
pub struct PulledCalendar {
    pub objects: Vec<Object>,
    pub removed: Vec<String>,
    pub delta_link: String,
    pub full_snapshot: bool,
}

#[derive(Debug)]
struct GraphResponse {
    status: u16,
    body: String,
}

#[derive(Clone)]
pub struct MicrosoftClient {
    agent: ureq::Agent,
    authorization: String,
    base_url: Url,
}

impl MicrosoftClient {
    pub fn new(access_token: &str) -> Result<Self> {
        Self::with_base_url(GRAPH_BASE_URL, access_token)
    }

    pub fn with_base_url(base_url: &str, access_token: &str) -> Result<Self> {
        let base_url = Url::parse(base_url.trim_end_matches('/')).context("invalid Graph URL")?;
        if !matches!(base_url.scheme(), "http" | "https") || base_url.host_str().is_none() {
            bail!("Microsoft Graph URL must be http(s)");
        }
        Ok(Self {
            agent: proxy::agent_for(proxy::global().as_ref())?,
            authorization: format!("Bearer {access_token}"),
            base_url,
        })
    }

    fn trusts(&self, url: &Url) -> bool {
        url.origin() == self.base_url.origin()
    }

    fn calendars_root(&self) -> Result<Url> {
        Ok(Url::parse(&format!(
            "{}/me/calendars",
            self.base_url.as_str().trim_end_matches('/')
        ))?)
    }

    fn send_json(
        &self,
        method: &str,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<GraphResponse> {
        if !self.trusts(url) {
            bail!(
                "Microsoft Graph returned an untrusted URL host: {}",
                url.host_str().unwrap_or_default()
            );
        }
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header("Authorization", &self.authorization)
            .header("Accept", "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let bytes = match body {
            Some(value) => {
                builder = builder.header("Content-Type", "application/json");
                serde_json::to_vec(value).context("encode Graph request")?
            }
            None => Vec::new(),
        };
        let request = builder.body(bytes).context("build Graph request")?;
        let mut response = request
            .with_agent(&self.agent)
            .configure()
            .allow_non_standard_methods(true)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(Duration::from_secs(60)))
            .run()
            .map_err(|err| {
                let reason = format!("{method} {}: {err}", super::redacted(url));
                if unreachable(&err) {
                    anyhow::Error::new(Unreachable(reason))
                } else {
                    anyhow!(reason)
                }
            })?;
        let status = response.status().as_u16();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let retry_after = retry_after_seconds(&header("retry-after"), crate::store::now_unix());
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY_BYTES)
            .read_to_string()
            .with_context(|| format!("read {method} {}", super::redacted(url)))?;
        match status {
            401 => Err(crate::microsoft_grant::Rejected(
                "Microsoft Calendar rejected the authorization. Reconnect Microsoft Calendar to resume syncing.",
            )
            .into()),
            429 | 503 => Err(RateLimited { retry_after }.into()),
            412 => Err(PreconditionFailed.into()),
            410 => Err(SyncTokenInvalid.into()),
            _ => Ok(GraphResponse { status, body }),
        }
    }

    /// List all calendars in the signed-in account. Returns `(calendars, default_calendar_url)`
    /// with the default calendar placed first.
    pub fn calendars(&self) -> Result<(Vec<Calendar>, Option<String>)> {
        let mut next = self.calendars_root()?;
        next.query_pairs_mut()
            .append_pair("$top", "100")
            .append_pair("$select", CALENDAR_SELECT);
        let mut seen = HashSet::new();
        let mut calendars = Vec::new();
        let mut default_url = None;

        for _ in 0..MAX_SYNC_PAGES {
            if !seen.insert(next.as_str().to_string()) {
                bail!("Microsoft calendars pagination stopped making progress");
            }
            let response = self.send_json("GET", &next, &[], None)?;
            if response.status != 200 {
                bail!(
                    "Microsoft Graph calendars returned HTTP {}: {}",
                    response.status,
                    graph_error_message(&response.body)
                );
            }
            let page: Value =
                serde_json::from_str(&response.body).context("parse Microsoft calendars")?;
            let items = page["value"].as_array().cloned().unwrap_or_default();
            for entry in items {
                let Some(id) = entry["id"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let url = calendar_url(self.base_url.as_str(), id);
                let is_default = entry["isDefaultCalendar"].as_bool().unwrap_or(false);
                let color = graph_color(
                    entry["hexColor"].as_str().unwrap_or_default(),
                    entry["color"].as_str().unwrap_or_default(),
                );
                let calendar = Calendar {
                    url: url.clone(),
                    name: entry["name"].as_str().unwrap_or("Calendar").to_string(),
                    color,
                    components: vec!["VEVENT".into()],
                    // Default to writable only when Graph explicitly says canEdit=true.
                    read_only: !entry["canEdit"].as_bool().unwrap_or(false),
                    ..Default::default()
                };
                if is_default {
                    default_url = Some(url);
                    calendars.insert(0, calendar);
                } else {
                    calendars.push(calendar);
                }
            }
            match page["@odata.nextLink"].as_str().filter(|s| !s.is_empty()) {
                Some(link) => next = Url::parse(link).context("parse calendars nextLink")?,
                None => return Ok((calendars, default_url)),
            }
        }
        bail!("Microsoft calendars returned too many pages")
    }

    pub fn make_calendar(&self, name: &str, color: &str) -> Result<String> {
        let mut body = json!({ "name": name.trim() });
        if let Some(hex) = crate::app::normalize_hex_color(color) {
            body["hexColor"] = json!(hex);
        }
        let url = self.calendars_root()?;
        let response = self.send_json("POST", &url, &[], Some(&body))?;
        if !(200..300).contains(&response.status) {
            if matches!(response.status, 403 | 405) {
                return Err(PropertyRefused.into());
            }
            bail!(
                "create Microsoft calendar returned HTTP {}: {}",
                response.status,
                graph_error_message(&response.body)
            );
        }
        let created: Value = serde_json::from_str(&response.body).context("parse created calendar")?;
        let id = created["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Microsoft Graph did not return the new calendar id"))?;
        Ok(calendar_url(self.base_url.as_str(), id))
    }

    pub fn update_calendar(
        &self,
        cal_url: &str,
        name: Option<&str>,
        color: Option<&str>,
    ) -> Result<()> {
        let mut body = serde_json::Map::new();
        if let Some(name) = name {
            body.insert("name".into(), json!(name.trim()));
        }
        if let Some(color) = color
            && let Some(hex) = crate::app::normalize_hex_color(color)
        {
            body.insert("hexColor".into(), json!(hex));
        }
        if body.is_empty() {
            return Ok(());
        }
        let url = Url::parse(cal_url)?;
        let response = self.send_json("PATCH", &url, &[], Some(&Value::Object(body)))?;
        match response.status {
            200..300 => Ok(()),
            403 | 405 => Err(PropertyRefused.into()),
            status => bail!(
                "update Microsoft calendar returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }

    pub fn delete_calendar(&self, cal_url: &str) -> Result<()> {
        let url = Url::parse(cal_url)?;
        let response = self.send_json("DELETE", &url, &[], None)?;
        match response.status {
            200..300 | 404 | 410 => Ok(()),
            403 | 405 => Err(PropertyRefused.into()),
            status => bail!(
                "delete Microsoft calendar returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }

    /// Pull events from a calendar via `/events/delta` (without `$top` — Graph
    /// forbids `$top` on SyncEvents and expects `Prefer: odata.maxpagesize`).
    /// Falls back to full paginated `/events` if initial delta returns 400/404/501.
    pub fn pull_events(&self, cal_url: &str, delta_link: &str) -> Result<PulledCalendar> {
        let base = cal_url.trim_end_matches('/');
        let is_initial = delta_link.trim().is_empty();
        let start_url = if is_initial {
            let mut url = Url::parse(&format!("{base}/events/delta"))?;
            url.query_pairs_mut().append_pair("$select", EVENT_SELECT);
            url
        } else {
            Url::parse(delta_link).context("invalid Microsoft deltaLink")?
        };
        let mut next = start_url;
        let mut seen = HashSet::new();
        let mut raw_events = Vec::new();
        let mut removed = Vec::new();
        let mut new_delta_link = String::new();
        let mut fallback = false;

        for page_index in 0..MAX_SYNC_PAGES {
            if !seen.insert(next.as_str().to_string()) {
                bail!("Microsoft events sync stopped making progress");
            }
            let response =
                self.send_json("GET", &next, &[("Prefer", PREFER_UTC_TEXT_PAGE)], None)?;
            if page_index == 0
                && is_initial
                && matches!(response.status, 400 | 404 | 501)
            {
                fallback = true;
                break;
            }
            if response.status != 200 {
                bail!(
                    "Microsoft Graph events returned HTTP {}: {}",
                    response.status,
                    graph_error_message(&response.body)
                );
            }
            let page: Value =
                serde_json::from_str(&response.body).context("parse Microsoft events page")?;
            for item in page["value"].as_array().into_iter().flatten() {
                if item.get("@removed").is_some() {
                    if let Some(id) = item["id"].as_str().filter(|s| !s.is_empty()) {
                        removed.push(event_url(base, id));
                    }
                    continue;
                }
                raw_events.push(item.clone());
            }
            if let Some(link) = page["@odata.nextLink"].as_str().filter(|s| !s.is_empty()) {
                next = Url::parse(link).context("parse events nextLink")?;
                continue;
            }
            if let Some(link) = page["@odata.deltaLink"].as_str().filter(|s| !s.is_empty()) {
                new_delta_link = link.to_string();
            }
            return Ok(PulledCalendar {
                objects: self.build_objects(base, raw_events)?,
                removed,
                delta_link: new_delta_link,
                full_snapshot: is_initial,
            });
        }
        if fallback {
            return self.pull_events_full(base);
        }
        bail!("Microsoft events sync returned too many pages")
    }

    fn pull_events_full(&self, cal_base: &str) -> Result<PulledCalendar> {
        let mut next = Url::parse(&format!("{cal_base}/events"))?;
        next.query_pairs_mut()
            .append_pair("$top", "100")
            .append_pair("$select", EVENT_SELECT);
        let mut seen = HashSet::new();
        let mut raw_events = Vec::new();
        for _ in 0..MAX_SYNC_PAGES {
            if !seen.insert(next.as_str().to_string()) {
                bail!("Microsoft full events listing stopped making progress");
            }
            let response =
                self.send_json("GET", &next, &[("Prefer", PREFER_UTC_TEXT)], None)?;
            if response.status != 200 {
                bail!(
                    "Microsoft Graph events returned HTTP {}: {}",
                    response.status,
                    graph_error_message(&response.body)
                );
            }
            let page: Value =
                serde_json::from_str(&response.body).context("parse Microsoft events")?;
            raw_events.extend(page["value"].as_array().cloned().unwrap_or_default());
            match page["@odata.nextLink"].as_str().filter(|s| !s.is_empty()) {
                Some(link) => next = Url::parse(link).context("parse events nextLink")?,
                None => {
                    return Ok(PulledCalendar {
                        objects: self.build_objects(cal_base, raw_events)?,
                        removed: Vec::new(),
                        delta_link: String::new(),
                        full_snapshot: true,
                    });
                }
            }
        }
        bail!("Microsoft full events listing returned too many pages")
    }

    fn build_objects(&self, cal_base: &str, items: Vec<Value>) -> Result<Vec<Object>> {
        let mut masters: HashMap<String, Value> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let mut exceptions_by_master: HashMap<String, Vec<Value>> = HashMap::new();

        for item in items {
            let Some(id) = item["id"].as_str().filter(|s| !s.is_empty()).map(str::to_string) else {
                continue;
            };
            match item["type"].as_str().unwrap_or("singleInstance") {
                "occurrence" => continue,
                "exception" => {
                    if let Some(master_id) = item["seriesMasterId"].as_str().filter(|s| !s.is_empty()) {
                        exceptions_by_master
                            .entry(master_id.to_string())
                            .or_default()
                            .push(item);
                    }
                }
                _ => {
                    if !masters.contains_key(&id) {
                        order.push(id.clone());
                    }
                    masters.insert(id, item);
                }
            }
        }

        // If a delta returned an exception without its series master, fetch the master.
        let missing_masters: Vec<String> = exceptions_by_master
            .keys()
            .filter(|id| !masters.contains_key(*id))
            .cloned()
            .collect();
        for master_id in missing_masters {
            let url = event_url(cal_base, &master_id);
            if let Ok(Some(master_json)) = self.get_event_json(&url) {
                order.push(master_id.clone());
                masters.insert(master_id, master_json);
            }
        }

        let mut objects = Vec::with_capacity(order.len());
        for id in order {
            let Some(item) = masters.get(&id) else {
                continue;
            };
            let exceptions = exceptions_by_master.remove(&id).unwrap_or_default();
            let ics = graph_event_to_ics(item, &exceptions);
            let etag = item["@odata.etag"].as_str().unwrap_or_default().to_string();
            objects.push(Object {
                url: event_url(cal_base, &id),
                etag,
                ics,
            });
        }
        Ok(objects)
    }

    fn get_event_json(&self, url_str: &str) -> Result<Option<Value>> {
        let mut url = Url::parse(url_str)?;
        if url.query().is_none() {
            url.query_pairs_mut().append_pair("$select", EVENT_SELECT);
        }
        let response = self.send_json("GET", &url, &[("Prefer", PREFER_UTC_TEXT)], None)?;
        match response.status {
            200 => Ok(Some(
                serde_json::from_str(&response.body).context("parse Microsoft event")?,
            )),
            404 | 410 => Ok(None),
            status => bail!(
                "GET Microsoft event returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }

    pub fn get_event(&self, url_str: &str) -> Result<Option<Object>> {
        let Some(item) = self.get_event_json(url_str)? else {
            return Ok(None);
        };
        let etag = item["@odata.etag"].as_str().unwrap_or_default().to_string();
        let ics = graph_event_to_ics(&item, &[]);
        Ok(Some(Object {
            url: url_str.to_string(),
            etag,
            ics,
        }))
    }

    pub fn create_event(&self, cal_url: &str, event: &CalendarEvent) -> Result<Written> {
        let base = cal_url.trim_end_matches('/');
        let url = Url::parse(&format!("{base}/events"))?;
        let payload = calendar_event_to_graph(event);
        let response = self.send_json("POST", &url, &[("Prefer", PREFER_UTC_TEXT)], Some(&payload))?;
        if !(200..300).contains(&response.status) {
            bail!(
                "create Microsoft event returned HTTP {}: {}",
                response.status,
                graph_error_message(&response.body)
            );
        }
        let created: Value = serde_json::from_str(&response.body).context("parse created event")?;
        let id = created["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Microsoft Graph did not return the created event id"))?;
        Ok(Written {
            url: event_url(base, id),
            etag: created["@odata.etag"].as_str().unwrap_or_default().to_string(),
            found: false,
        })
    }

    pub fn update_event(
        &self,
        url_str: &str,
        etag: Option<&str>,
        event: &CalendarEvent,
    ) -> Result<Written> {
        let url = Url::parse(url_str)?;
        let payload = calendar_event_to_graph(event);
        let mut headers = vec![("Prefer", PREFER_UTC_TEXT)];
        if let Some(etag) = etag.filter(|s| !s.is_empty()) {
            headers.push(("If-Match", etag));
        }
        let response = self.send_json("PATCH", &url, &headers, Some(&payload))?;
        match response.status {
            200..300 => {
                let updated: Value = serde_json::from_str(&response.body).unwrap_or_default();
                Ok(Written {
                    url: url_str.to_string(),
                    etag: updated["@odata.etag"].as_str().unwrap_or_default().to_string(),
                    found: false,
                })
            }
            404 | 410 => Err(PreconditionFailed.into()),
            status => bail!(
                "update Microsoft event returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }

    pub fn delete_event(&self, url_str: &str, etag: Option<&str>) -> Result<()> {
        let url = Url::parse(url_str)?;
        let headers: Vec<(&str, &str)> = etag
            .filter(|s| !s.is_empty())
            .map(|e| ("If-Match", e))
            .into_iter()
            .collect();
        let response = self.send_json("DELETE", &url, &headers, None)?;
        match response.status {
            200..300 | 404 | 410 => Ok(()),
            status => bail!(
                "delete Microsoft event returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }

    /// Answer a meeting invitation using Graph's dedicated action endpoint.
    pub fn respond_event(&self, url_str: &str, response_status: &str) -> Result<()> {
        let action = match response_status {
            "accepted" => "accept",
            "tentative" => "tentativelyAccept",
            "declined" => "decline",
            _ => return Ok(()),
        };
        let url = Url::parse(&format!("{}/{action}", url_str.trim_end_matches('/')))?;
        let response = self.send_json("POST", &url, &[], Some(&json!({ "sendResponse": true })))?;
        match response.status {
            200..300 | 404 => Ok(()),
            status => bail!(
                "Microsoft event RSVP ({action}) returned HTTP {status}: {}",
                graph_error_message(&response.body)
            ),
        }
    }
}

pub fn calendar_url(base: &str, cal_id: &str) -> String {
    let encoded = percent_encoding::utf8_percent_encode(cal_id, percent_encoding::NON_ALPHANUMERIC)
        .to_string()
        .replace("%2D", "-")
        .replace("%5F", "_");
    format!("{}/me/calendars/{encoded}", base.trim_end_matches('/'))
}

pub fn event_url(cal_url: &str, event_id: &str) -> String {
    let encoded =
        percent_encoding::utf8_percent_encode(event_id, percent_encoding::NON_ALPHANUMERIC)
            .to_string()
            .replace("%2D", "-")
            .replace("%5F", "_");
    format!("{}/events/{encoded}", cal_url.trim_end_matches('/'))
}

fn graph_error_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| body.chars().take(200).collect())
}

fn graph_color(hex: &str, named: &str) -> String {
    if let Some(norm) = crate::app::normalize_hex_color(hex) {
        return norm;
    }
    match named {
        "lightBlue" => "#3b82f6",
        "lightGreen" => "#22c55e",
        "lightOrange" => "#f97316",
        "lightGray" => "#94a3b8",
        "lightYellow" => "#eab308",
        "lightTeal" => "#14b8a6",
        "lightPink" => "#ec4899",
        "lightBrown" => "#a16207",
        "lightRed" => "#ef4444",
        _ => "",
    }
    .to_string()
}

/// Convert a Microsoft Graph event (and optional exception overrides) to RFC 5545 VCALENDAR.
pub fn graph_event_to_ics(item: &Value, exceptions: &[Value]) -> String {
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".to_string(),
        "PRODID:-//Meron//Microsoft Graph//EN".to_string(),
    ];
    push_vevent_lines(&mut lines, item, None);
    let master_uid = item["iCalUId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| item["id"].as_str())
        .unwrap_or_default();
    for exception in exceptions {
        push_vevent_lines(&mut lines, exception, Some(master_uid));
    }
    lines.push("END:VCALENDAR".to_string());
    let mut out = String::new();
    for line in lines {
        fold_into(&mut out, &line);
    }
    out
}

fn push_vevent_lines(lines: &mut Vec<String>, item: &Value, override_uid: Option<&str>) {
    let uid = override_uid
        .filter(|s| !s.is_empty())
        .or_else(|| item["iCalUId"].as_str().filter(|s| !s.is_empty()))
        .or_else(|| item["id"].as_str())
        .unwrap_or_default();
    let all_day = item["isAllDay"].as_bool().unwrap_or(false);
    let recurrence = item.get("recurrence").filter(|v| v.is_object());
    let is_recurring = recurrence.is_some();

    lines.push("BEGIN:VEVENT".to_string());
    lines.push(format!("UID:{}", escape_ics(uid)));

    // Choose timezone for recurring timed events so wall-clock times survive DST.
    let series_tz_name = if !all_day && is_recurring {
        recurrence
            .and_then(|r| r["range"]["recurrenceTimeZone"].as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| item["start"]["timeZone"].as_str())
            .and_then(windows_to_iana)
    } else {
        None
    };
    let series_tz = series_tz_name
        .as_deref()
        .and_then(|name| name.parse::<Tz>().ok());

    if let Some(original) = item["originalStart"].as_str().filter(|s| !s.is_empty())
        && let Some(rec_line) = format_ics_datetime("RECURRENCE-ID", original, all_day, series_tz_name.as_deref(), series_tz)
    {
        lines.push(rec_line);
    }

    if let Some(start_str) = item["start"]["dateTime"].as_str()
        && let Some(dtstart) = format_ics_datetime(
            "DTSTART",
            start_str,
            all_day,
            series_tz_name.as_deref(),
            series_tz,
        )
    {
        lines.push(dtstart);
    }
    if let Some(end_str) = item["end"]["dateTime"].as_str() {
        let adjusted_end = if all_day {
            ensure_exclusive_all_day_end(item["start"]["dateTime"].as_str().unwrap_or(end_str), end_str)
        } else {
            end_str.to_string()
        };
        if let Some(dtend) = format_ics_datetime(
            "DTEND",
            &adjusted_end,
            all_day,
            series_tz_name.as_deref(),
            series_tz,
        ) {
            lines.push(dtend);
        }
    }

    if let Some(summary) = item["subject"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("SUMMARY:{}", escape_ics(summary)));
    }
    if let Some(body) = item["body"]["content"].as_str().filter(|s| !s.trim().is_empty()) {
        lines.push(format!("DESCRIPTION:{}", escape_ics(body.trim())));
    }
    if let Some(location) = item["location"]["displayName"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("LOCATION:{}", escape_ics(location)));
    }
    if let Some(rec) = recurrence
        && let Some(rrule) = graph_recurrence_to_rrule(rec, all_day)
    {
        lines.push(format!("RRULE:{rrule}"));
    }
    if item["isCancelled"].as_bool().unwrap_or(false) {
        lines.push("STATUS:CANCELLED".to_string());
    }
    if let Some(addr) = item["organizer"]["emailAddress"]["address"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        let cn = item["organizer"]["emailAddress"]["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|name| format!(";CN={}", escape_param(name)))
            .unwrap_or_default();
        lines.push(format!("ORGANIZER{cn}:mailto:{addr}"));
    }
    for attendee in item["attendees"].as_array().into_iter().flatten() {
        let Some(addr) = attendee["emailAddress"]["address"]
            .as_str()
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let partstat = match attendee["status"]["response"].as_str().unwrap_or_default() {
            "accepted" | "organizer" => "ACCEPTED",
            "tentativelyAccepted" => "TENTATIVE",
            "declined" => "DECLINED",
            _ => "NEEDS-ACTION",
        };
        let cn = attendee["emailAddress"]["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|name| format!(";CN={}", escape_param(name)))
            .unwrap_or_default();
        lines.push(format!("ATTENDEE;PARTSTAT={partstat}{cn}:mailto:{addr}"));
    }
    lines.push("END:VEVENT".to_string());
}

fn ensure_exclusive_all_day_end(start: &str, end: &str) -> String {
    let parse_date = |s: &str| {
        s.get(..10)
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
    };
    match (parse_date(start), parse_date(end)) {
        (Some(s), Some(e)) if e <= s => (s + chrono::Duration::days(1))
            .format("%Y-%m-%dT00:00:00")
            .to_string(),
        _ => end.to_string(),
    }
}

fn parse_graph_utc(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    // Graph often returns fractional seconds without trailing 'Z' when Prefer: outlook.timezone="UTC"
    let no_z = trimmed.trim_end_matches('Z');
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(no_z, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

fn format_ics_datetime(
    prop: &str,
    raw: &str,
    all_day: bool,
    tz_name: Option<&str>,
    tz: Option<Tz>,
) -> Option<String> {
    if all_day {
        let date_str = raw.get(..10)?;
        let date = NaiveDate::parse_from_str(date_str, "%Y-%m-%d").ok()?;
        return Some(format!("{prop};VALUE=DATE:{}", date.format("%Y%m%d")));
    }
    let dt = parse_graph_utc(raw)?;
    if let (Some(name), Some(tz)) = (tz_name, tz)
        && name != "UTC"
        && name != "Etc/UTC"
    {
        let local = dt.with_timezone(&tz);
        return Some(format!(
            "{prop};TZID={name}:{}",
            local.format("%Y%m%dT%H%M%S")
        ));
    }
    Some(format!("{prop}:{}", dt.format("%Y%m%dT%H%M%SZ")))
}

fn graph_recurrence_to_rrule(rec: &Value, all_day: bool) -> Option<String> {
    let pattern = &rec["pattern"];
    let range = &rec["range"];
    let interval = pattern["interval"].as_u64().unwrap_or(1).max(1);
    let mut parts = Vec::new();

    match pattern["type"].as_str()? {
        "daily" => parts.push("FREQ=DAILY".to_string()),
        "weekly" => {
            parts.push("FREQ=WEEKLY".to_string());
            let days = graph_days_of_week(&pattern["daysOfWeek"]);
            if !days.is_empty() {
                parts.push(format!("BYDAY={}", days.join(",")));
            }
        }
        "absoluteMonthly" => {
            parts.push("FREQ=MONTHLY".to_string());
            if let Some(day) = pattern["dayOfMonth"].as_u64().filter(|&d| (1..=31).contains(&d)) {
                parts.push(format!("BYMONTHDAY={day}"));
            }
        }
        "relativeMonthly" => {
            parts.push("FREQ=MONTHLY".to_string());
            let nth = graph_index(pattern["index"].as_str().unwrap_or("first"));
            if let Some(day) = pattern["daysOfWeek"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .and_then(graph_weekday)
            {
                parts.push(format!("BYDAY={nth}{day}"));
            }
        }
        "absoluteYearly" => {
            parts.push("FREQ=YEARLY".to_string());
            if let Some(month) = pattern["month"].as_u64().filter(|&m| (1..=12).contains(&m)) {
                parts.push(format!("BYMONTH={month}"));
            }
            if let Some(day) = pattern["dayOfMonth"].as_u64().filter(|&d| (1..=31).contains(&d)) {
                parts.push(format!("BYMONTHDAY={day}"));
            }
        }
        "relativeYearly" => {
            parts.push("FREQ=YEARLY".to_string());
            if let Some(month) = pattern["month"].as_u64().filter(|&m| (1..=12).contains(&m)) {
                parts.push(format!("BYMONTH={month}"));
            }
            let nth = graph_index(pattern["index"].as_str().unwrap_or("first"));
            if let Some(day) = pattern["daysOfWeek"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .and_then(graph_weekday)
            {
                parts.push(format!("BYDAY={nth}{day}"));
            }
        }
        _ => return None,
    }
    if interval > 1 {
        parts.push(format!("INTERVAL={interval}"));
    }
    match range["type"].as_str().unwrap_or("noEnd") {
        "numbered" => {
            if let Some(count) = range["numberOfOccurrences"].as_u64().filter(|&c| c > 0) {
                parts.push(format!("COUNT={count}"));
            }
        }
        "endDate" => {
            if let Some(date) = range["endDate"]
                .as_str()
                .and_then(|s| NaiveDate::parse_from_str(s.get(..10)?, "%Y-%m-%d").ok())
            {
                if all_day {
                    parts.push(format!("UNTIL={}", date.format("%Y%m%d")));
                } else {
                    parts.push(format!("UNTIL={}T235959Z", date.format("%Y%m%d")));
                }
            }
        }
        _ => {}
    }
    Some(parts.join(";"))
}

fn graph_days_of_week(val: &Value) -> Vec<&'static str> {
    val.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(graph_weekday)
        .collect()
}

fn graph_weekday(day: &str) -> Option<&'static str> {
    match day.to_ascii_lowercase().as_str() {
        "monday" => Some("MO"),
        "tuesday" => Some("TU"),
        "wednesday" => Some("WE"),
        "thursday" => Some("TH"),
        "friday" => Some("FR"),
        "saturday" => Some("SA"),
        "sunday" => Some("SU"),
        _ => None,
    }
}

fn ics_weekday_to_graph(day: &str) -> Option<&'static str> {
    match day.to_ascii_uppercase().as_str() {
        "MO" => Some("monday"),
        "TU" => Some("tuesday"),
        "WE" => Some("wednesday"),
        "TH" => Some("thursday"),
        "FR" => Some("friday"),
        "SA" => Some("saturday"),
        "SU" => Some("sunday"),
        _ => None,
    }
}

fn graph_index(index: &str) -> i32 {
    match index.to_ascii_lowercase().as_str() {
        "first" => 1,
        "second" => 2,
        "third" => 3,
        "fourth" => 4,
        "last" => -1,
        _ => 1,
    }
}

fn nth_to_graph_index(nth: i32) -> &'static str {
    match nth {
        1 => "first",
        2 => "second",
        3 => "third",
        4 => "fourth",
        _ => "last",
    }
}

/// Convert a Meron `CalendarEvent` to a Microsoft Graph event JSON payload.
pub fn calendar_event_to_graph(event: &CalendarEvent) -> Value {
    let (start_dt, end_dt, tz_name) = if event.all_day {
        let start = Utc
            .timestamp_opt(event.start_at, 0)
            .single()
            .unwrap_or_else(Utc::now)
            .format("%Y-%m-%dT00:00:00")
            .to_string();
        let end_ts = event.end_at.max(event.start_at + 86_400);
        let end = Utc
            .timestamp_opt(end_ts, 0)
            .single()
            .unwrap_or_else(Utc::now)
            .format("%Y-%m-%dT00:00:00")
            .to_string();
        (start, end, "UTC".to_string())
    } else if !event.tzid.is_empty()
        && let Ok(tz) = event.tzid.parse::<Tz>()
    {
        let start = Utc
            .timestamp_opt(event.start_at, 0)
            .single()
            .unwrap_or_else(Utc::now)
            .with_timezone(&tz)
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        let end = Utc
            .timestamp_opt(event.end_at.max(event.start_at), 0)
            .single()
            .unwrap_or_else(Utc::now)
            .with_timezone(&tz)
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        let zone = iana_to_windows(&event.tzid).unwrap_or("UTC").to_string();
        (start, end, zone)
    } else {
        let start = Utc
            .timestamp_opt(event.start_at, 0)
            .single()
            .unwrap_or_else(Utc::now)
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        let end = Utc
            .timestamp_opt(event.end_at.max(event.start_at), 0)
            .single()
            .unwrap_or_else(Utc::now)
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        (start, end, "UTC".to_string())
    };

    let mut payload = json!({
        "subject": event.title,
        "body": { "contentType": "text", "content": event.notes },
        "location": { "displayName": event.location },
        "isAllDay": event.all_day,
        "start": { "dateTime": start_dt, "timeZone": tz_name },
        "end": { "dateTime": end_dt, "timeZone": tz_name },
    });

    if event.recurring && !event.rrule.is_empty() {
        let start_date = Utc
            .timestamp_opt(event.start_at, 0)
            .single()
            .map(|dt| dt.date_naive())
            .unwrap_or_else(|| Utc::now().date_naive());
        if let Some(rec) = rrule_to_graph_recurrence(&event.rrule, start_date, &tz_name) {
            payload["recurrence"] = rec;
        }
    } else if !event.recurring {
        payload["recurrence"] = Value::Null;
    }

    if let Some(alerts) = &event.alerts {
        if let Some(&first) = alerts.first() {
            payload["isReminderOn"] = json!(true);
            payload["reminderMinutesBeforeStart"] = json!(if event.all_day {
                first.saturating_mul(24 * 60)
            } else {
                first
            });
        } else {
            payload["isReminderOn"] = json!(false);
        }
    }
    payload
}

fn rrule_to_graph_recurrence(rrule: &str, start_date: NaiveDate, tz_name: &str) -> Option<Value> {
    let raw = match rrule.trim().to_ascii_lowercase().as_str() {
        "daily" => "FREQ=DAILY",
        "weekly" => "FREQ=WEEKLY",
        "monthly" => "FREQ=MONTHLY",
        "yearly" => "FREQ=YEARLY",
        _ => rrule.trim(),
    };
    let mut map: HashMap<String, String> = HashMap::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_uppercase(), v.trim().to_string());
        }
    }
    let freq = map.get("FREQ")?.to_ascii_uppercase();
    let interval = map
        .get("INTERVAL")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1)
        .max(1);
    let mut pattern = match freq.as_str() {
        "DAILY" => json!({ "type": "daily", "interval": interval }),
        "WEEKLY" => {
            let mut days: Vec<&str> = map
                .get("BYDAY")
                .into_iter()
                .flat_map(|v| v.split(','))
                .filter_map(ics_weekday_to_graph)
                .collect();
            if days.is_empty() {
                days.push(match start_date.weekday() {
                    chrono::Weekday::Mon => "monday",
                    chrono::Weekday::Tue => "tuesday",
                    chrono::Weekday::Wed => "wednesday",
                    chrono::Weekday::Thu => "thursday",
                    chrono::Weekday::Fri => "friday",
                    chrono::Weekday::Sat => "saturday",
                    chrono::Weekday::Sun => "sunday",
                });
            }
            json!({ "type": "weekly", "interval": interval, "daysOfWeek": days })
        }
        "MONTHLY" => {
            if let Some(byday) = map.get("BYDAY") {
                let token = byday.split(',').next().unwrap_or(byday).trim();
                let split_at = token.len().saturating_sub(2);
                let (num_str, day_str) = token.split_at(split_at);
                let nth = num_str.parse::<i32>().unwrap_or(1);
                let day = ics_weekday_to_graph(day_str)?;
                json!({
                    "type": "relativeMonthly",
                    "interval": interval,
                    "daysOfWeek": [day],
                    "index": nth_to_graph_index(nth),
                })
            } else {
                let day = map
                    .get("BYMONTHDAY")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or_else(|| start_date.day());
                json!({ "type": "absoluteMonthly", "interval": interval, "dayOfMonth": day })
            }
        }
        "YEARLY" => {
            let month = map
                .get("BYMONTH")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or_else(|| start_date.month());
            let day = map
                .get("BYMONTHDAY")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or_else(|| start_date.day());
            json!({
                "type": "absoluteYearly",
                "interval": interval,
                "month": month,
                "dayOfMonth": day,
            })
        }
        _ => return None,
    };
    if let Some(wkst) = map.get("WKST").and_then(|v| ics_weekday_to_graph(v)) {
        pattern["firstDayOfWeek"] = json!(wkst);
    }

    let range = if let Some(count) = map.get("COUNT").and_then(|v| v.parse::<u32>().ok()) {
        json!({
            "type": "numbered",
            "startDate": start_date.format("%Y-%m-%d").to_string(),
            "numberOfOccurrences": count,
            "recurrenceTimeZone": tz_name,
        })
    } else if let Some(until) = map.get("UNTIL").and_then(|v| {
        v.get(..8)
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y%m%d").ok())
    }) {
        json!({
            "type": "endDate",
            "startDate": start_date.format("%Y-%m-%d").to_string(),
            "endDate": until.format("%Y-%m-%d").to_string(),
            "recurrenceTimeZone": tz_name,
        })
    } else {
        json!({
            "type": "noEnd",
            "startDate": start_date.format("%Y-%m-%d").to_string(),
            "recurrenceTimeZone": tz_name,
        })
    };
    Some(json!({ "pattern": pattern, "range": range }))
}

fn escape_ics(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\r', "")
        .replace('\n', "\\n")
        .replace(';', "\\;")
        .replace(',', "\\,")
}

fn escape_param(value: &str) -> String {
    let cleaned = value.replace(['\r', '\n', '"'], " ");
    if cleaned.contains([';', ':', ',']) {
        format!("\"{cleaned}\"")
    } else {
        cleaned
    }
}

/// Subset of CLDR Windows <-> IANA timezone mappings covering Microsoft's
/// common regions. Pass-through when `name` is already a valid IANA zone.
const WINDOWS_IANA: &[(&str, &str)] = &[
    ("UTC", "UTC"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("Romance Standard Time", "Europe/Paris"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("FLE Standard Time", "Europe/Kyiv"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("SA Western Standard Time", "America/Caracas"),
    ("Venezuela Standard Time", "America/Caracas"),
    ("Eastern Standard Time", "America/New_York"),
    ("US Eastern Standard Time", "America/Indiana/Indianapolis"),
    ("Central Standard Time", "America/Chicago"),
    ("Central Standard Time (Mexico)", "America/Mexico_City"),
    ("Canada Central Standard Time", "America/Regina"),
    ("Mountain Standard Time", "America/Denver"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("SA Eastern Standard Time", "America/Cayenne"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("Argentina Standard Time", "America/Argentina/Buenos_Aires"),
    ("Pacific SA Standard Time", "America/Santiago"),
    ("Paraguay Standard Time", "America/Asuncion"),
    ("Montevideo Standard Time", "America/Montevideo"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("Arab Standard Time", "Asia/Riyadh"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("India Standard Time", "Asia/Kolkata"),
    ("China Standard Time", "Asia/Shanghai"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
];

pub fn windows_to_iana(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((_, iana)) = WINDOWS_IANA
        .iter()
        .find(|(win, _)| win.eq_ignore_ascii_case(trimmed))
    {
        return Some((*iana).to_string());
    }
    if trimmed.parse::<Tz>().is_ok() {
        return Some(trimmed.to_string());
    }
    None
}

pub fn iana_to_windows(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((win, _)) = WINDOWS_IANA
        .iter()
        .find(|(_, iana)| iana.eq_ignore_ascii_case(trimmed))
    {
        return Some(*win);
    }
    WINDOWS_IANA
        .iter()
        .find(|(win, _)| win.eq_ignore_ascii_case(trimmed))
        .map(|(win, _)| *win)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn serve(
        responses: Vec<(&'static str, Vec<(&'static str, &'static str)>, String)>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, headers, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let req = crate::test_support::read_http_request(&mut stream);
                let _ = tx.send(req);
                let mut head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(body.as_bytes()).unwrap();
            }
        });
        (base, rx)
    }

    #[test]
    fn lists_calendars_across_pages_with_default_first_and_colors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let next = format!("{base}/me/calendars?page=2");
        std::thread::spawn(move || {
            let pages = [
                json!({
                    "value": [
                        { "id": "fam", "name": "Family", "color": "lightGreen", "hexColor": "", "canEdit": false, "isDefaultCalendar": false }
                    ],
                    "@odata.nextLink": next
                }),
                json!({
                    "value": [
                        { "id": "def", "name": "Calendario", "color": "auto", "hexColor": "", "canEdit": true, "isDefaultCalendar": true },
                        { "id": "work", "name": "Work", "color": "auto", "hexColor": "#123456", "canEdit": true, "isDefaultCalendar": false }
                    ]
                }),
            ];
            for page in pages {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = crate::test_support::read_http_request(&mut stream);
                let body = page.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let client = MicrosoftClient::with_base_url(&base, "tok").unwrap();
        let (calendars, default_url) = client.calendars().unwrap();
        assert_eq!(calendars.len(), 3);
        assert_eq!(calendars[0].name, "Calendario");
        assert!(!calendars[0].read_only);
        assert_eq!(calendars[0].color, "");
        assert_eq!(default_url.as_deref(), Some(calendars[0].url.as_str()));
        assert_eq!(calendars[1].color, "#22c55e");
        assert!(calendars[1].read_only);
        assert_eq!(calendars[2].color, "#123456");
    }

    #[test]
    fn pull_events_omits_top_on_delta_and_handles_removed_and_fallback() {
        let (base, rx) = serve(vec![
            (
                "200 OK",
                vec![],
                json!({
                    "value": [
                        {
                            "id": "evt-1",
                            "@odata.etag": "W/\"1\"",
                            "iCalUId": "uid-1@outlook.com",
                            "subject": "Standup",
                            "body": { "contentType": "text", "content": "Daily check-in" },
                            "location": { "displayName": "Teams" },
                            "isAllDay": false,
                            "type": "singleInstance",
                            "start": { "dateTime": "2026-12-29T14:00:00.0000000", "timeZone": "UTC" },
                            "end": { "dateTime": "2026-12-29T14:30:00.0000000", "timeZone": "UTC" }
                        },
                        {
                            "id": "evt-gone",
                            "@removed": { "reason": "deleted" }
                        }
                    ],
                    "@odata.deltaLink": "http://placeholder/delta"
                })
                .to_string(),
            ),
            // Fallback when initial /events/delta returns 400.
            (
                "400 Bad Request",
                vec![],
                r#"{"error":{"message":"delta unsupported"}}"#.into(),
            ),
            (
                "200 OK",
                vec![],
                json!({
                    "value": [{
                        "id": "evt-2",
                        "@odata.etag": "W/\"2\"",
                        "iCalUId": "uid-2@outlook.com",
                        "subject": "Holiday",
                        "isAllDay": true,
                        "type": "singleInstance",
                        "start": { "dateTime": "2027-01-01T00:00:00.0000000", "timeZone": "UTC" },
                        "end": { "dateTime": "2027-01-02T00:00:00.0000000", "timeZone": "UTC" }
                    }]
                })
                .to_string(),
            ),
        ]);
        let client = MicrosoftClient::with_base_url(&base, "tok").unwrap();
        let cal = calendar_url(&base, "cal-1");

        let pulled = client.pull_events(&cal, "").unwrap();
        let req = rx.recv().unwrap();
        assert!(req.contains("/events/delta?"), "{req}");
        assert!(!req.contains("$top"), "delta must never include $top: {req}");
        assert!(req.contains("odata.maxpagesize="), "{req}");
        assert_eq!(pulled.objects.len(), 1);
        assert_eq!(pulled.removed, vec![event_url(&cal, "evt-gone")]);
        assert!(pulled.objects[0].ics.contains("UID:uid-1@outlook.com"));
        assert!(pulled.objects[0].ics.contains("SUMMARY:Standup"));
        assert!(pulled.full_snapshot);

        // Fallback path.
        let fallback = client.pull_events(&cal, "").unwrap();
        assert_eq!(fallback.objects.len(), 1);
        assert!(fallback.delta_link.is_empty());
        assert!(fallback.full_snapshot);
        assert!(fallback.objects[0].ics.contains("DTSTART;VALUE=DATE:20270101"));
    }

    #[test]
    fn converts_recurring_windows_zone_event_and_back() {
        let item = json!({
            "id": "series-1",
            "@odata.etag": "W/\"9\"",
            "iCalUId": "series-uid",
            "subject": "Weekly Sync",
            "isAllDay": false,
            "type": "seriesMaster",
            "start": { "dateTime": "2026-12-29T14:00:00.0000000", "timeZone": "UTC" },
            "end": { "dateTime": "2026-12-29T15:00:00.0000000", "timeZone": "UTC" },
            "recurrence": {
                "pattern": { "type": "weekly", "interval": 2, "daysOfWeek": ["tuesday", "thursday"] },
                "range": { "type": "numbered", "startDate": "2026-12-29", "numberOfOccurrences": 5, "recurrenceTimeZone": "SA Western Standard Time" }
            }
        });
        let ics = graph_event_to_ics(&item, &[]);
        assert!(ics.contains("DTSTART;TZID=America/Caracas:20261229T100000"), "{ics}");
        assert!(ics.contains("RRULE:FREQ=WEEKLY;BYDAY=TU,TH;INTERVAL=2;COUNT=5"), "{ics}");
        let parsed = super::super::ics::event_from_ics(&ics).unwrap();
        assert!(parsed.recurring);
        assert_eq!(parsed.tzid, "America/Caracas");

        let back = calendar_event_to_graph(&CalendarEvent {
            title: "Weekly Sync".into(),
            start_at: parsed.start_at,
            end_at: parsed.end_at,
            all_day: false,
            recurring: true,
            rrule: "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;COUNT=5".into(),
            tzid: "America/Caracas".into(),
            alerts: Some(vec![15]),
            ..Default::default()
        });
        assert_eq!(back["start"]["timeZone"], "SA Western Standard Time");
        assert_eq!(back["recurrence"]["pattern"]["type"], "weekly");
        assert_eq!(back["recurrence"]["range"]["numberOfOccurrences"], 5);
        assert_eq!(back["reminderMinutesBeforeStart"], 15);
    }

    #[test]
    fn maps_401_410_412_and_429_retry_after() {
        let (base, _rx) = serve(vec![
            ("401 Unauthorized", vec![], "{}".into()),
            ("410 Gone", vec![], "{}".into()),
            ("412 Precondition Failed", vec![], "{}".into()),
            ("429 Too Many Requests", vec![("Retry-After", "42")], "{}".into()),
        ]);
        let client = MicrosoftClient::with_base_url(&base, "tok").unwrap();
        let cal = calendar_url(&base, "c");
        let evt = event_url(&cal, "e");
        let sample = CalendarEvent {
            title: "X".into(),
            start_at: 1_700_000_000,
            end_at: 1_700_003_600,
            ..Default::default()
        };
        assert!(client.calendars().unwrap_err().is::<crate::microsoft_grant::Rejected>());
        assert!(client.pull_events(&cal, &format!("{base}/delta")).unwrap_err().is::<SyncTokenInvalid>());
        assert!(client.update_event(&evt, Some("W/\"1\""), &sample).unwrap_err().is::<PreconditionFailed>());
        let err = client.delete_event(&evt, None).unwrap_err();
        assert_eq!(err.downcast_ref::<RateLimited>().unwrap().retry_after, Some(42));
    }
}
