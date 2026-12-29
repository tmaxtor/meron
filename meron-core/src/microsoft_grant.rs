//! One Microsoft authorization per Microsoft account (personal MSA or
//! Microsoft 365 / Entra ID), shared by Graph services that sync with it
//! (Calendar today; Contacts or To Do later).
//!
//! The `microsoft_grants` table maps the lowercased address to the secret id
//! the refresh token is kept under, and to the scopes Microsoft last reported
//! for it.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::engine::{Engine, default_oauth_client};
use crate::oauth::{self, MICROSOFT_CALENDAR_SCOPE, Tokens};
use crate::secrets::Secrets;

#[derive(Clone, Default)]
pub(crate) struct Grant {
    id: String,
    refresh_token: String,
    access_token: String,
    expires_at: i64,
    scopes: Option<HashSet<String>>,
}

/// Grants by address; `None` when the store was checked and holds none.
pub(crate) type Grants = HashMap<String, Option<Grant>>;

const SERVICES: [(&str, &str); 1] = [(MICROSOFT_CALENDAR_SCOPE, "Microsoft Calendar")];

fn key(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

fn parse_scopes(scope: Option<&str>) -> Option<HashSet<String>> {
    scope
        .map(|scope| {
            scope
                .split_whitespace()
                .map(|s| s.to_string())
                .collect::<HashSet<_>>()
        })
        .filter(|scopes| !scopes.is_empty())
}

fn has_scope(scopes: &HashSet<String>, needed: &str) -> bool {
    let needed_lower = needed.to_ascii_lowercase();
    let short = needed_lower
        .strip_prefix("https://graph.microsoft.com/")
        .unwrap_or(&needed_lower);
    scopes.iter().any(|s| {
        let s_lower = s.to_ascii_lowercase();
        s_lower == needed_lower || s_lower == short
    })
}

fn join_scopes(scopes: &Option<HashSet<String>>) -> String {
    let mut scopes: Vec<&str> = scopes.iter().flatten().map(String::as_str).collect();
    scopes.sort_unstable();
    scopes.join(" ")
}

fn lock(engine: &Engine) -> Result<std::sync::MutexGuard<'_, Connection>> {
    engine.db.lock().map_err(|_| anyhow!("store lock poisoned"))
}

// Lock order everywhere: the store, then the grants, then the connects.
fn grants(engine: &Engine) -> Result<std::sync::MutexGuard<'_, Grants>> {
    engine
        .microsoft_grants
        .lock()
        .map_err(|_| anyhow!("Microsoft grant lock poisoned"))
}

fn connecting(
    engine: &Engine,
) -> Result<std::sync::MutexGuard<'_, HashMap<String, Vec<&'static str>>>> {
    engine
        .microsoft_connecting
        .lock()
        .map_err(|_| anyhow!("Microsoft grant lock poisoned"))
}

fn load(engine: &Engine, email: &str) -> Result<Option<Grant>> {
    if let Some(known) = grants(engine)?.get(&key(email)) {
        return Ok(known.clone());
    }
    load_locked(engine, &*lock(engine)?, email)
}

fn load_locked(engine: &Engine, conn: &Connection, email: &str) -> Result<Option<Grant>> {
    let email = key(email);
    if let Some(known) = grants(engine)?.get(&email) {
        return Ok(known.clone());
    }
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT id, scopes FROM microsoft_grants WHERE email=?1",
            [&email],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((id, scopes)) = row else {
        return Ok(grants(engine)?.entry(email).or_insert(None).clone());
    };
    let Some(refresh_token) = engine
        .host
        .load_secret(conn, &id)
        .refresh_token
        .filter(|token| !token.is_empty())
    else {
        return Ok(None);
    };
    let stored = Grant {
        id,
        refresh_token,
        scopes: parse_scopes(Some(&scopes)),
        ..Grant::default()
    };
    Ok(grants(engine)?.entry(email).or_insert(Some(stored)).clone())
}

fn save(
    engine: &Engine,
    conn: &Connection,
    email: &str,
    grant: Grant,
    previous: Option<&str>,
) -> Result<()> {
    if previous != Some(grant.refresh_token.as_str()) {
        engine.host.store_secret(
            conn,
            &grant.id,
            &Secrets {
                refresh_token: Some(grant.refresh_token.clone()),
                ..Default::default()
            },
        )?;
    }
    conn.execute(
        "INSERT INTO microsoft_grants(email, id, scopes) VALUES (?1, ?2, ?3)
         ON CONFLICT(email) DO UPDATE SET id=excluded.id, scopes=excluded.scopes",
        params![key(email), grant.id, join_scopes(&grant.scopes)],
    )?;
    grants(engine)?.insert(key(email), Some(grant));
    Ok(())
}

fn delete(engine: &Engine, conn: &Connection, email: &str, id: &str) -> Result<()> {
    engine.host.delete_secret(conn, id)?;
    conn.execute("DELETE FROM microsoft_grants WHERE email=?1", [key(email)])?;
    grants(engine)?.insert(key(email), None);
    Ok(())
}

fn is_revoked_error(err: &str) -> bool {
    [
        "invalid_grant",
        "interaction_required",
        "consent_required",
        "AADSTS65001",
        "AADSTS70008",
        "AADSTS50173",
    ]
    .iter()
    .any(|needle| err.contains(needle))
}

/// A current access token for `email` that covers `scope`, refreshing the
/// grant when needed. `None` when no grant is held, Microsoft no longer honors
/// it, or it does not cover `scope`: a browser sign-in is needed then.
pub(crate) fn access_token(engine: &Engine, email: &str, scope: &str) -> Result<Option<String>> {
    access_token_with(engine, &client(), email, scope, false)
}

fn client() -> oauth::Client {
    default_oauth_client(oauth::MICROSOFT_CALENDAR_PROVIDER)
}

fn access_token_with(
    engine: &Engine,
    client: &oauth::Client,
    email: &str,
    scope: &str,
    fresh: bool,
) -> Result<Option<String>> {
    for _ in 0..3 {
        if let Refresh::Done(token) = try_access_token(engine, client, email, scope, fresh)? {
            return Ok(token);
        }
    }
    Ok(None)
}

enum Refresh {
    Done(Option<String>),
    Superseded,
}

fn try_access_token(
    engine: &Engine,
    client: &oauth::Client,
    email: &str,
    scope: &str,
    fresh: bool,
) -> Result<Refresh> {
    let Some(grant) = load(engine, email)? else {
        return Ok(Refresh::Done(None));
    };
    if let Some(scopes) = &grant.scopes {
        if !has_scope(scopes, scope) {
            return Ok(Refresh::Done(None));
        }
        if !fresh
            && !grant.access_token.is_empty()
            && grant.expires_at > crate::store::now_unix() + 60
        {
            return Ok(Refresh::Done(Some(grant.access_token)));
        }
    }
    let tokens = match oauth::refresh_microsoft_graph(client, &grant.refresh_token, scope) {
        Ok(tokens) => tokens,
        Err(err) if is_revoked_error(&err) => {
            let conn = lock(engine)?;
            if !is_current(engine, email, &grant)? {
                return Ok(Refresh::Superseded);
            }
            delete(engine, &conn, email, &grant.id)?;
            return Ok(Refresh::Done(None));
        }
        Err(_) => bail!("Could not refresh Microsoft authorization. Try again."),
    };
    let refreshed = Grant {
        id: grant.id.clone(),
        refresh_token: tokens
            .refresh_token
            .filter(|token| !token.is_empty())
            .unwrap_or_else(|| grant.refresh_token.clone()),
        access_token: tokens.access_token,
        expires_at: crate::store::now_unix().saturating_add(tokens.expires_in.unwrap_or(3600)),
        scopes: parse_scopes(tokens.scope.as_deref()).or_else(|| grant.scopes.clone()),
    };
    let covered = refreshed
        .scopes
        .as_ref()
        .is_none_or(|scopes| has_scope(scopes, scope));
    let access = refreshed.access_token.clone();
    let conn = lock(engine)?;
    if !is_current(engine, email, &grant)? {
        return Ok(Refresh::Superseded);
    }
    save(engine, &conn, email, refreshed, Some(&grant.refresh_token))?;
    Ok(Refresh::Done(covered.then_some(access)))
}

fn is_current(engine: &Engine, email: &str, grant: &Grant) -> Result<bool> {
    Ok(matches!(
        grants(engine)?.get(&key(email)),
        Some(Some(current)) if current.id == grant.id && current.refresh_token == grant.refresh_token
    ))
}

/// Microsoft refused a Graph request's authorization (HTTP 401) though the
/// grant refreshed: only a new browser sign-in can fix that.
#[derive(Debug)]
pub(crate) struct Rejected(pub &'static str);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Rejected {}

pub(crate) fn sign_in_after(
    engine: &Engine,
    email: &str,
    scope: &str,
    params: &Value,
    err: &anyhow::Error,
) -> Result<Option<Vec<&'static str>>> {
    let reused = params
        .get("access_token")
        .and_then(Value::as_str)
        .is_none_or(|token| token.trim().is_empty());
    if !reused || !err.is::<Rejected>() {
        return Ok(None);
    }
    Ok(Some(needed_scopes(engine, &*lock(engine)?, email, scope)?))
}

#[derive(Debug)]
pub(crate) enum Connected {
    Token(String),
    SignIn(Vec<&'static str>),
}

pub(crate) fn connect(
    engine: &Engine,
    email: &str,
    scope: &str,
    params: &Value,
) -> Result<Connected> {
    connect_with(engine, &client(), email, scope, params)
}

fn connect_with(
    engine: &Engine,
    client: &oauth::Client,
    email: &str,
    scope: &str,
    params: &Value,
) -> Result<Connected> {
    let text = |key: &str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let Some(access_token) = text("access_token") else {
        return Ok(
            match access_token_with(engine, client, email, scope, true) {
                Ok(Some(token)) => Connected::Token(token),
                Ok(None) | Err(_) => {
                    Connected::SignIn(needed_scopes(engine, &*lock(engine)?, email, scope)?)
                }
            },
        );
    };
    let tokens = Tokens {
        access_token,
        refresh_token: text("refresh_token"),
        expires_in: params.get("expires_in").and_then(Value::as_i64),
        id_token: None,
        scope: text("scope"),
    };
    save_sign_in(engine, email, &tokens, scope)?;
    Ok(Connected::Token(tokens.access_token))
}

fn needed_scopes(
    engine: &Engine,
    conn: &Connection,
    email: &str,
    scope: &str,
) -> Result<Vec<&'static str>> {
    let email = key(email);
    let calendar = crate::caldav::store::accounts(conn)?
        .iter()
        .any(|account| account.microsoft && account.username.eq_ignore_ascii_case(&email));
    let connecting = connecting(engine)?.get(&email).cloned().unwrap_or_default();
    Ok(SERVICES
        .iter()
        .map(|(known, _)| *known)
        .filter(|known| {
            *known == scope
                || connecting.contains(known)
                || (*known == MICROSOFT_CALENDAR_SCOPE && calendar)
        })
        .collect())
}

fn save_sign_in(engine: &Engine, email: &str, tokens: &Tokens, scope: &str) -> Result<()> {
    let scopes = parse_scopes(tokens.scope.as_deref()).unwrap_or_default();
    let conn = lock(engine)?;
    if !scopes.is_empty() {
        let missing: Vec<&str> = needed_scopes(engine, &conn, email, scope)?
            .into_iter()
            .filter(|needed| !has_scope(&scopes, needed))
            .filter_map(|needed| SERVICES.iter().find(|(known, _)| *known == needed))
            .map(|(_, service)| *service)
            .collect();
        if !missing.is_empty() {
            bail!(
                "Allow Meron to access {} when signing in to Microsoft",
                missing.join(" and ")
            );
        }
    }
    let previous = load_locked(engine, &conn, email)?;
    let refresh_token = tokens
        .refresh_token
        .clone()
        .or_else(|| previous.as_ref().map(|grant| grant.refresh_token.clone()))
        .ok_or_else(|| anyhow!("Microsoft sign-in did not return a refresh token"))?;
    let effective_scopes = if scopes.is_empty() {
        previous.as_ref().and_then(|g| g.scopes.clone())
    } else {
        Some(scopes)
    };
    let grant = Grant {
        id: match &previous {
            Some(grant) => grant.id.clone(),
            None => conn
                .query_row(
                    "SELECT id FROM microsoft_grants WHERE email=?1",
                    [key(email)],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or_else(|| crate::tasks::new_id("microsoft-grant")),
        },
        refresh_token,
        access_token: tokens.access_token.clone(),
        expires_at: crate::store::now_unix().saturating_add(tokens.expires_in.unwrap_or(3600)),
        scopes: effective_scopes,
    };
    let previous = previous.map(|grant| grant.refresh_token);
    save(engine, &conn, email, grant, previous.as_deref())
}

pub(crate) struct Pending<'a> {
    engine: &'a Engine,
    email: String,
    scope: &'static str,
}

pub(crate) fn pending<'a>(engine: &'a Engine, email: &str, scope: &'static str) -> Pending<'a> {
    let email = key(email);
    let conn = engine.db.lock();
    if let Ok(mut connecting) = connecting(engine) {
        connecting.entry(email.clone()).or_default().push(scope);
    }
    drop(conn);
    Pending {
        engine,
        email,
        scope,
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Ok(mut connecting) = connecting(self.engine)
            && let Some(scopes) = connecting.get_mut(&self.email)
        {
            if let Some(at) = scopes.iter().position(|scope| *scope == self.scope) {
                scopes.swap_remove(at);
            }
            if scopes.is_empty() {
                connecting.remove(&self.email);
            }
        }
    }
}

pub(crate) fn abandon(pending: Pending<'_>) -> Result<()> {
    let engine = pending.engine;
    let email = pending.email.clone();
    drop(pending);
    release(engine, &*lock(engine)?, &email)
}

pub(crate) fn release(engine: &Engine, conn: &Connection, email: &str) -> Result<()> {
    if !needed_scopes(engine, conn, email, "")?.is_empty() {
        return Ok(());
    }
    let id: Option<String> = conn
        .query_row(
            "SELECT id FROM microsoft_grants WHERE email=?1",
            [key(email)],
            |row| row.get(0),
        )
        .optional()?;
    match id {
        Some(id) => delete(engine, conn, email, &id),
        None => {
            grants(engine)?.insert(key(email), None);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Host(Arc<Mutex<HashMap<String, Secrets>>>);

    impl crate::engine::EngineHost for Host {
        fn open_db(&self) -> Result<rusqlite::Connection> {
            crate::store::open_at(":memory:")
        }
        fn apply_secret(&self, _: &rusqlite::Connection, _: &str, _: &mut crate::imap::Creds) {}
        fn store_secret(
            &self,
            _: &rusqlite::Connection,
            id: &str,
            secrets: &Secrets,
        ) -> Result<()> {
            self.0.lock().unwrap().insert(id.into(), secrets.clone());
            Ok(())
        }
        fn load_secret(&self, _: &rusqlite::Connection, id: &str) -> Secrets {
            self.0.lock().unwrap().get(id).cloned().unwrap_or_default()
        }
        fn delete_secret(&self, _: &rusqlite::Connection, id: &str) -> Result<()> {
            self.0.lock().unwrap().remove(id);
            Ok(())
        }
    }

    fn token_server(
        responses: Vec<(&'static str, String)>,
    ) -> (oauth::Client, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = tx.send(crate::test_support::read_http_request(&mut stream));
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let client = oauth::Client {
            provider: oauth::MICROSOFT_CALENDAR_PROVIDER.into(),
            client_id: "ms-client".into(),
            token_url: url,
            ..Default::default()
        };
        (client, rx)
    }

    fn stored(engine: &Engine, host: &Host, email: &str) -> Option<String> {
        let id: String = engine
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT id FROM microsoft_grants WHERE email=?1",
                [key(email)],
                |row| row.get(0),
            )
            .ok()?;
        host.0.lock().unwrap().get(&id)?.refresh_token.clone()
    }

    fn sign_in(scope: &str) -> Value {
        json!({
            "access_token": "fresh-access",
            "refresh_token": "fresh-refresh",
            "expires_in": 3600,
            "scope": scope,
        })
    }

    #[test]
    fn saves_refreshes_rotates_and_clears_revoked_grants() {
        let host = Host::default();
        let engine = Engine::new(Box::new(host.clone())).unwrap();
        let email = "ada@outlook.com";
        let (client, requests) = token_server(vec![
            (
                "200 OK",
                format!(
                    r#"{{"access_token":"a1","refresh_token":"rotated-refresh","expires_in":3600,"scope":"{MICROSOFT_CALENDAR_SCOPE}"}}"#
                ),
            ),
            (
                "400 Bad Request",
                r#"{"error":"interaction_required","error_description":"AADSTS65001: consent required"}"#.into(),
            ),
        ]);

        // No grant yet -> sign in requested.
        match connect_with(&engine, &client, email, MICROSOFT_CALENDAR_SCOPE, &json!({})).unwrap() {
            Connected::SignIn(scopes) => assert_eq!(scopes, vec![MICROSOFT_CALENDAR_SCOPE]),
            Connected::Token(_) => panic!("expected sign-in"),
        }

        // Save sign-in with short scope name variant.
        connect_with(
            &engine,
            &client,
            email,
            MICROSOFT_CALENDAR_SCOPE,
            &sign_in("openid email Calendars.ReadWrite"),
        )
        .unwrap();
        assert_eq!(
            stored(&engine, &host, email).as_deref(),
            Some("fresh-refresh")
        );

        // Fresh reconnect refreshes and rotates the refresh token.
        match connect_with(&engine, &client, email, MICROSOFT_CALENDAR_SCOPE, &json!({})).unwrap() {
            Connected::Token(tok) => assert_eq!(tok, "a1"),
            Connected::SignIn(_) => panic!("expected refreshed token"),
        }
        let body = requests.recv().unwrap();
        assert!(body.contains("refresh_token=fresh-refresh"), "{body}");
        assert!(body.contains("Calendars.ReadWrite"), "{body}");
        assert_eq!(
            stored(&engine, &host, email).as_deref(),
            Some("rotated-refresh")
        );

        // Interaction required / AADSTS65001 drops the grant.
        if let Some(Some(grant)) = engine.microsoft_grants.lock().unwrap().values_mut().next() {
            grant.expires_at = 0;
        }
        assert_eq!(
            access_token_with(&engine, &client, email, MICROSOFT_CALENDAR_SCOPE, false).unwrap(),
            None
        );
        assert!(requests.recv().is_ok());
        assert!(host.0.lock().unwrap().is_empty());
        let rows: i64 = engine
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM microsoft_grants", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn release_keeps_grant_while_account_exists_or_connects() {
        let host = Host::default();
        let engine = Engine::new(Box::new(host.clone())).unwrap();
        let email = "work@contoso.com";
        let release = || release(&engine, &engine.db.lock().unwrap(), email).unwrap();
        connect(
            &engine,
            email,
            MICROSOFT_CALENDAR_SCOPE,
            &sign_in(&format!("openid email {MICROSOFT_CALENDAR_SCOPE}")),
        )
        .unwrap();

        let guard = pending(&engine, "Work@Contoso.com", MICROSOFT_CALENDAR_SCOPE);
        release();
        assert!(stored(&engine, &host, email).is_some());

        engine
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO dav_accounts(id, server_url, username, json) VALUES ('dav-ms', 'https://graph.microsoft.com/v1.0/me/calendars', ?1, '{\"microsoft\":true}')",
                [email],
            )
            .unwrap();
        drop(guard);
        release();
        assert!(stored(&engine, &host, email).is_some());

        engine
            .db
            .lock()
            .unwrap()
            .execute("DELETE FROM dav_accounts WHERE id='dav-ms'", [])
            .unwrap();
        release();
        assert!(stored(&engine, &host, email).is_none());
        assert!(host.0.lock().unwrap().is_empty());
    }

    #[test]
    fn only_a_rejected_reused_grant_asks_for_a_sign_in() {
        let engine = Engine::new(Box::new(Host::default())).unwrap();
        let email = "ada@outlook.com";
        let rejected = anyhow::Error::from(Rejected("Microsoft Calendar rejected authorization."));
        assert_eq!(
            sign_in_after(&engine, email, MICROSOFT_CALENDAR_SCOPE, &json!({}), &rejected).unwrap(),
            Some(vec![MICROSOFT_CALENDAR_SCOPE])
        );
        assert_eq!(
            sign_in_after(
                &engine,
                email,
                MICROSOFT_CALENDAR_SCOPE,
                &sign_in(MICROSOFT_CALENDAR_SCOPE),
                &rejected
            )
            .unwrap(),
            None
        );
    }
}
