// Copyright (c) 2026 Tyler Martin
// Licensed under FSL-1.1-ALv2 (see LICENSE)

use std::collections::HashMap;
use std::pin::pin;
use std::time::Duration;

use async_imap::Session;
use chrono::{DateTime, FixedOffset};
use envelope_email_store::ImapSecurity;
use envelope_email_store::models::{
    AccountWithCredentials, AttachmentMeta, FolderStats, Message, MessageSummary, PartialFetch,
};
use futures_util::{StreamExt, TryStreamExt};
use imap_proto::types::{BodyStructure, ContentEncoding, MessageSection, SectionPath};
use mail_parser::MimeHeaders;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::errors::ImapError;
use crate::ingress;

/// Reject strings containing characters that could be used for IMAP command injection.
pub fn validate_imap_input(s: &str) -> Result<(), ImapError> {
    if s.contains('\r')
        || s.contains('\n')
        || s.contains('\0')
        || s.contains('{')
        || s.contains('}')
    {
        return Err(ImapError::Protocol(
            "invalid characters in input".to_string(),
        ));
    }
    Ok(())
}

/// Format a mailbox name as a quoted IMAP string for commands that async-imap
/// does not quote internally, such as UID COPY.
///
/// async-imap quotes mailbox arguments for SELECT/STATUS, but `uid_copy` places
/// the target mailbox directly into the command. Passing a bare mailbox with a
/// space, e.g. WorkMail/Exchange `Junk E-mail`, makes the server parse only the
/// first atom and fail with "folder not found". Quoting is valid for ordinary
/// mailbox names too and preserves literal names while escaping quoted-string
/// metacharacters.
pub fn imap_mailbox_arg(mailbox: &str) -> String {
    format!("\"{}\"", mailbox.replace('\\', r"\\").replace('"', "\\\""))
}

/// IMAP `SEARCH` key tokens recognized by RFC 3501 (plus common extensions).
///
/// Used to decide whether a user-supplied search string is already a
/// field-qualified IMAP query (e.g. `FROM bob`, `SUBJECT foo`, `OR ...`) or a
/// bare free-text term (e.g. `Hillan`, `régimen matrimonial`) that should be
/// treated as a `TEXT` search instead of being passed through raw — a raw bare
/// term is not a valid IMAP search key and silently returns zero matches on
/// most servers. See issue #63.
const IMAP_SEARCH_KEYS: &[&str] = &[
    "ALL",
    "ANSWERED",
    "BCC",
    "BEFORE",
    "BODY",
    "CC",
    "DELETED",
    "DRAFT",
    "FLAGGED",
    "FROM",
    "HEADER",
    "KEYWORD",
    "LARGER",
    "NEW",
    "NOT",
    "OLD",
    "ON",
    "OR",
    "RECENT",
    "SEEN",
    "SENTBEFORE",
    "SENTON",
    "SENTSINCE",
    "SINCE",
    "SMALLER",
    "SUBJECT",
    "TEXT",
    "TO",
    "UID",
    "UNANSWERED",
    "UNDELETED",
    "UNDRAFT",
    "UNFLAGGED",
    "UNKEYWORD",
    "UNSEEN",
];

/// Normalize a user search query into a valid IMAP `SEARCH` criteria string.
///
/// If the query already begins with a recognized IMAP search key (or a `(`
/// grouping / `*` charset-style construct), it is treated as an already
/// field-qualified query and passed through unchanged. Otherwise the entire
/// query is treated as bare free text and wrapped as `TEXT "<query>"` so bare
/// terms search message text instead of silently matching nothing.
///
/// The wrapped form escapes IMAP quoted-string metacharacters. Callers must
/// still run [`validate_imap_input`] (CRLF/NUL/brace rejection) on the result.
pub fn normalize_search_query(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return trimmed.to_string();
    }

    // Grouped or already-structured queries pass through untouched.
    if trimmed.starts_with('(') {
        return trimmed.to_string();
    }

    let first_token = trimmed
        .split_whitespace()
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();

    if IMAP_SEARCH_KEYS.contains(&first_token.as_str()) {
        return trimmed.to_string();
    }

    // Bare free-text term: wrap as a TEXT search with a quoted, escaped argument.
    let escaped = trimmed.replace('\\', r"\\").replace('"', "\\\"");
    format!("TEXT \"{escaped}\"")
}

pub type ImapSession = Session<TlsStream<TcpStream>>;

#[derive(Debug, Clone)]
pub struct RawMessage {
    pub uid: u32,
    pub message_id: Option<String>,
    pub flags: Vec<String>,
    pub internal_date: Option<DateTime<FixedOffset>>,
    pub size: u32,
    pub rfc822: Vec<u8>,
}

/// RFC822.SIZE obtained before fetching an untrusted raw message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawMessageSize {
    pub uid: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct MessageHeader {
    pub uid: u32,
    pub message_id: Option<String>,
    pub size: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct PeekHeaderSummary {
    pub uid: u32,
    pub from_addr: Option<String>,
    pub subject: Option<String>,
    pub date: Option<String>,
}

pub const QUICKSTART_PEEK_FETCH_DESCRIPTOR: &str =
    "(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])";
/// Batch summary FETCH: envelope metadata plus the provider spam-scoring
/// headers, requested via `BODY.PEEK[HEADER.FIELDS (...)]`.
///
/// `BODY.PEEK` (not `BODY[]`) means the fetch never sets `\Seen`, and only the
/// two named header fields are transferred — no message bodies. This keeps
/// rule preview/run header-only and read-only. `message_summary_from_fetch`
/// derives `provider_spam` from these fields.
pub const FETCH_SUMMARY_DESCRIPTOR: &str =
    "(UID FLAGS ENVELOPE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (X-MIGADU-SPAM-SCORE X-SPAM-SCORE)])";

#[derive(Debug, Clone, Copy)]
pub struct SelectedMailbox {
    pub exists: u32,
    pub uid_validity: Option<u32>,
    pub uid_next: Option<u32>,
}

impl SelectedMailbox {
    pub fn uidvalidity_key(self) -> u32 {
        self.uid_validity.unwrap_or(0)
    }

    pub fn last_uid(self) -> Option<u32> {
        self.uid_next.and_then(|uid_next| uid_next.checked_sub(1))
    }
}

/// IMAP client wrapping an authenticated async-imap session.
pub struct ImapClient {
    session: ImapSession,
    /// True once this session has already emitted the "bare EXPUNGE fallback"
    /// warning, so [`expunge_uids`] warns at most once per connection.
    warned_bare_expunge: bool,
    message_id_search: MessageIdSearch,
}

impl ImapClient {
    pub fn session_mut(&mut self) -> &mut ImapSession {
        &mut self.session
    }
}

/// How [`expunge_uids`] will remove `\Deleted` messages, chosen from the
/// server's advertised capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpungeStrategy {
    /// Server advertises `UIDPLUS`: scope the expunge to exactly `seq_set`.
    UidScoped(String),
    /// Server lacks `UIDPLUS`: bare `EXPUNGE` (removes ALL `\Deleted` messages).
    BareAll,
}

/// Pure decision + command-string formatter, split out so both the capability
/// choice and the exact `UID EXPUNGE <seq_set>` wire form are unit-testable
/// without a live session. `has_uidplus` comes from
/// `Capabilities::has_str("UIDPLUS")` at the call site.
fn choose_expunge_strategy(has_uidplus: bool, seq_set: &str) -> ExpungeStrategy {
    if has_uidplus {
        ExpungeStrategy::UidScoped(format!("UID EXPUNGE {seq_set}"))
    } else {
        ExpungeStrategy::BareAll
    }
}

/// Expunge exactly the messages named by `seq_set`, never other sessions'
/// `\Deleted` messages.
///
/// The currently selected mailbox must already have `\Deleted` set on the
/// target UIDs. If the server advertises `UIDPLUS` (RFC 4315) we issue
/// `UID EXPUNGE <seq_set>`, which removes only messages that are both
/// `\Deleted` AND in `seq_set` — so a `\Deleted` message flagged by a
/// concurrent client survives.
///
/// If the server lacks `UIDPLUS` we fall back to a bare `EXPUNGE`, which
/// removes EVERY `\Deleted` message in the mailbox. That is the RFC 3501
/// behavior and can collaterally delete messages another session flagged;
/// there is no safe alternative on such servers, so we accept the residual
/// risk and emit a one-time warning per connection.
///
/// `seq_set` is validated to contain no injection characters before use.
pub async fn expunge_uids(client: &mut ImapClient, seq_set: &str) -> Result<(), ImapError> {
    expunge_uids_in(
        &mut client.session,
        &mut client.warned_bare_expunge,
        seq_set,
    )
    .await
}

async fn expunge_uids_in<T>(
    session: &mut Session<T>,
    warned_bare_expunge: &mut bool,
    seq_set: &str,
) -> Result<(), ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(seq_set)?;

    let has_uidplus = session
        .capabilities()
        .await
        .map_err(|e| ImapError::Protocol(format!("CAPABILITY: {e}")))?
        .has_str("UIDPLUS");

    match choose_expunge_strategy(has_uidplus, seq_set) {
        ExpungeStrategy::UidScoped(_) => {
            let stream = session
                .uid_expunge(seq_set)
                .await
                .map_err(|e| ImapError::Protocol(format!("UID EXPUNGE {seq_set}: {e}")))?;
            finish_command(stream, &format!("UID EXPUNGE {seq_set}")).await?;
        }
        ExpungeStrategy::BareAll => {
            if !*warned_bare_expunge {
                *warned_bare_expunge = true;
                warn!(
                    "server lacks UIDPLUS; falling back to bare EXPUNGE, which removes \
                     ALL \\Deleted messages in the mailbox and may collaterally delete \
                     messages flagged by other sessions"
                );
            }
            let expunge_stream = session
                .expunge()
                .await
                .map_err(|e| ImapError::Protocol(format!("EXPUNGE: {e}")))?;
            finish_command(expunge_stream, "EXPUNGE").await?;
        }
    }
    Ok(())
}

/// Read a command's replies to their end. async-imap yields a transport error
/// again on every later poll, so skipping errors here would spin forever on a
/// dropped connection.
pub(crate) async fn finish_command<S, I>(replies: S, command: &str) -> Result<(), ImapError>
where
    S: futures_util::Stream<Item = async_imap::error::Result<I>>,
{
    let mut replies = pin!(replies);
    while let Some(reply) = replies.next().await {
        reply.map_err(|e| ImapError::Protocol(format!("{command} response: {e}")))?;
    }
    Ok(())
}

/// Connect to an IMAP server over TLS and authenticate.
pub async fn connect(account: &AccountWithCredentials) -> Result<ImapClient, ImapError> {
    Ok(ImapClient {
        session: open_session(account).await?,
        warned_bare_expunge: false,
        message_id_search: MessageIdSearch::for_host(&account.account.imap_host),
    })
}

/// Connect, start TLS the way the account is set up for (implicit TLS, or
/// STARTTLS on port 143 or with `--imap-security starttls`), verify the
/// server's certificate (the public roots, or the account's pinned
/// certificate), and authenticate.
pub(crate) async fn open_session(
    account: &AccountWithCredentials,
) -> Result<ImapSession, ImapError> {
    open_session_within(account, PRE_LOGIN_TIMEOUT).await
}

/// How long everything before LOGIN may take: the TCP connect, STARTTLS, the
/// TLS handshake and the greeting. The IMAP connect path had no timeout at
/// all, so this one constant covers implicit TLS and STARTTLS alike. A mode
/// mismatch (STARTTLS against a server that speaks TLS from the first byte,
/// or the reverse) leaves both sides waiting for the other, and the dashboard
/// holds its shared IMAP pool lock across a connect. Shorter than the 30s
/// login check in `accounts add`, so that check reports this error.
pub(crate) const PRE_LOGIN_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) async fn open_session_within(
    account: &AccountWithCredentials,
    limit: Duration,
) -> Result<ImapSession, ImapError> {
    let host = &account.account.imap_host;
    let port = account.account.imap_port;
    let username = account.effective_imap_username();
    let security = account.server_tls.imap_security_for(port);

    info!(
        "connecting to IMAP {host}:{port} ({}) as {username}",
        security.label()
    );

    let deadline = tokio::time::Instant::now() + limit;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| {
            ImapError::Connection(format!("{host}:{port}: connect timed out after {limit:?}"))
        })?
        .map_err(|e| ImapError::Connection(format!("{host}:{port}: {e}")))?;

    let client = tokio::time::timeout_at(deadline, async {
        let tcp = match security {
            ImapSecurity::Tls => tcp,
            ImapSecurity::Starttls => starttls(tcp, host, port).await?,
        };

        let tls_stream = crate::tls::handshake(
            tcp,
            host,
            port,
            account.server_tls.pinned_cert.as_deref(),
            &account.account.username,
        )
        .await
        .map_err(|f| ImapError::Connection(f.message))?;

        let mut client = async_imap::Client::new(tls_stream);

        // Drain the server greeting before issuing LOGIN. async-imap's `Client::new`
        // does not consume the untagged `* OK ...` greeting; if we pipeline LOGIN
        // before reading it, some Dovecot-compatible servers can reset the
        // connection. The canonical async-imap pattern is to read the
        // greeting first — see the crate's lib.rs docs. After STARTTLS the
        // greeting was read before TLS and the server sends no second one.
        if security == ImapSecurity::Tls {
            read_imap_greeting(&mut client, host).await?;
        }
        Ok::<_, ImapError>(client)
    })
    .await
    .map_err(|_| tls_setup_timed_out(account, security, limit))??;

    let session = authenticate_client(client, account, host).await?;

    debug!("IMAP session established for {username}@{host}");
    Ok(session)
}

/// The server took the connection but TLS was not up within `limit`. The
/// usual cause is the wrong `--imap-security` for the server, so say which
/// one to try.
fn tls_setup_timed_out(
    account: &AccountWithCredentials,
    security: ImapSecurity,
    limit: Duration,
) -> ImapError {
    let host = &account.account.imap_host;
    let port = account.account.imap_port;
    let user = &account.account.username;
    let advice = match security {
        ImapSecurity::Starttls => format!(
            "This account starts IMAP with STARTTLS. If the server uses TLS from the first \
             byte, as Proton Mail Bridge does with its IMAP connection mode set to SSL, use \
             --imap-security tls (for a saved account: envelope accounts tls --account {user} \
             --imap-security tls)"
        ),
        ImapSecurity::Tls => format!(
            "This account starts IMAP with TLS from the first byte. If the server expects \
             STARTTLS first, as Proton Mail Bridge does by default, use --imap-security \
             starttls (for a saved account: envelope accounts tls --account {user} \
             --imap-security starttls)"
        ),
    };
    ImapError::Connection(format!(
        "IMAP setup with {host}:{port} timed out after {limit:?}: the server accepted the \
         connection, but TLS was not set up, so Envelope gave up before signing in. {advice}"
    ))
}

/// Longest line accepted before TLS starts.
const MAX_PLAIN_LINE: u64 = 8192;

/// Upgrade a plain IMAP connection with STARTTLS (RFC 3501 section 6.2.1).
/// Only `CAPABILITY` and `STARTTLS` cross the wire before TLS, so no
/// credential can. A server that does not offer STARTTLS is refused.
async fn starttls(tcp: TcpStream, host: &str, port: u16) -> Result<TcpStream, ImapError> {
    use tokio::io::AsyncWriteExt;

    let refused = |why: String| ImapError::Connection(format!("{host}:{port} {why}"));
    let mut stream = tokio::io::BufReader::new(tcp);

    let greeting = read_plain_line(&mut stream, host, port).await?;
    if !starts_with_ignore_case(&greeting, "* OK") {
        return Err(refused(format!(
            "greeted with {:?} instead of `* OK`; not starting TLS",
            greeting.trim_end()
        )));
    }

    stream
        .write_all(b"S1 CAPABILITY\r\n")
        .await
        .map_err(|e| refused(format!("CAPABILITY: {e}")))?;
    let mut offers_starttls = false;
    loop {
        let line = read_plain_line(&mut stream, host, port).await?;
        if starts_with_ignore_case(&line, "* CAPABILITY ") {
            offers_starttls |= line
                .split_whitespace()
                .any(|cap| cap.eq_ignore_ascii_case("STARTTLS"));
        } else if let Some(status) = line.strip_prefix("S1 ") {
            if !starts_with_ignore_case(status, "OK") {
                return Err(refused(format!(
                    "refused CAPABILITY: {}",
                    status.trim_end()
                )));
            }
            break;
        }
    }
    if !offers_starttls {
        return Err(refused(
            "does not offer STARTTLS, so Envelope will not sign in over this unencrypted \
             connection. If the server uses TLS from the first byte, set --imap-security tls"
                .to_string(),
        ));
    }

    stream
        .write_all(b"S2 STARTTLS\r\n")
        .await
        .map_err(|e| refused(format!("STARTTLS: {e}")))?;
    loop {
        let line = read_plain_line(&mut stream, host, port).await?;
        if let Some(status) = line.strip_prefix("S2 ") {
            if !starts_with_ignore_case(status, "OK") {
                return Err(refused(format!("refused STARTTLS: {}", status.trim_end())));
            }
            break;
        }
    }
    // Bytes that arrived before TLS but would be read after it are an
    // injection attempt (CVE-2011-0411 class): refuse rather than discard.
    if !stream.buffer().is_empty() {
        return Err(refused(
            "sent data after agreeing to STARTTLS, before TLS began; refusing the connection"
                .to_string(),
        ));
    }
    Ok(stream.into_inner())
}

async fn read_plain_line(
    stream: &mut tokio::io::BufReader<TcpStream>,
    host: &str,
    port: u16,
) -> Result<String, ImapError> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    let mut line = String::new();
    let read = (&mut *stream)
        .take(MAX_PLAIN_LINE)
        .read_line(&mut line)
        .await
        .map_err(|e| ImapError::Connection(format!("{host}:{port} before STARTTLS: {e}")))?;
    if read == 0 {
        return Err(ImapError::Connection(format!(
            "{host}:{port} closed the connection before STARTTLS"
        )));
    }
    if !line.ends_with('\n') {
        return Err(ImapError::Connection(format!(
            "{host}:{port} sent a line longer than {MAX_PLAIN_LINE} bytes before STARTTLS"
        )));
    }
    Ok(line)
}

fn starts_with_ignore_case(line: &str, prefix: &str) -> bool {
    line.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Read and discard the untagged `* OK ...` greeting from a freshly constructed
/// `async_imap::Client`. Returns an `ImapError::Connection` if the server closes
/// the stream without a greeting or returns an I/O error mid-greeting.
///
/// `host` is used only for error context and never logged with credentials.
/// SASL XOAUTH2 for async-imap. Gmail answers `AUTHENTICATE XOAUTH2` with an
/// empty continuation, which gets the bearer string; on failure it sends a
/// second continuation carrying error JSON, which must get an empty reply so
/// the server can finish with a tagged NO.
struct Xoauth2Authenticator {
    initial: Option<String>,
}

impl async_imap::Authenticator for Xoauth2Authenticator {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> String {
        self.initial.take().unwrap_or_default()
    }
}

/// Signs a greeted client in: SASL XOAUTH2 for an OAuth account, LOGIN
/// otherwise. An OAuth placeholder is never offered as a password.
pub(crate) async fn authenticate_client<T>(
    client: async_imap::Client<T>,
    account: &AccountWithCredentials,
    host: &str,
) -> Result<Session<T>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let username = account.effective_imap_username();
    if let Some(grant) = &account.oauth {
        let token = crate::oauth_session::access_token(grant)
            .await
            .map_err(|e| {
                ImapError::Auth(crate::oauth_session::token_failure(
                    &account.account.username,
                    &e,
                ))
            })?;
        let authenticator = Xoauth2Authenticator {
            initial: Some(crate::oauth::xoauth2_initial_response(username, &token)),
        };
        return client
            .authenticate("XOAUTH2", authenticator)
            .await
            .map_err(|(e, _)| {
                ImapError::Auth(format!(
                    "XOAUTH2 rejected for {username}@{host}: {e}; {}",
                    crate::oauth_session::reauth_hint(&account.account.username)
                ))
            });
    }
    let password = account.effective_imap_password();
    if envelope_email_store::oauth_grants::is_oauth_password(password) {
        return Err(ImapError::Auth(format!(
            "{username} signs in with OAuth but no sign-in was loaded; {}",
            crate::oauth_session::reauth_hint(&account.account.username)
        )));
    }
    client
        .login(username, password)
        .await
        .map_err(|(e, _)| ImapError::Auth(format!("login failed for {username}@{host}: {e}")))
}

pub(crate) async fn read_imap_greeting<T>(
    client: &mut async_imap::Client<T>,
    host: &str,
) -> Result<(), ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let _greeting = client
        .read_response()
        .await
        .ok_or_else(|| ImapError::Connection(format!("no IMAP greeting from {host}")))?
        .map_err(|e| ImapError::Connection(format!("greeting from {host}: {e}")))?;
    Ok(())
}

/// List all mailbox folders.
pub async fn list_folders(client: &mut ImapClient) -> Result<Vec<String>, ImapError> {
    let mailboxes = client
        .session
        .list(Some(""), Some("*"))
        .await
        .map_err(|e| ImapError::Protocol(format!("LIST command failed: {e}")))?;

    let mut folders = Vec::new();
    let mut stream = mailboxes;
    while let Some(item) = stream.next().await {
        match item {
            Ok(mailbox) => folders.push(mailbox.name().to_string()),
            Err(e) => return Err(ImapError::Protocol(format!("LIST parse error: {e}"))),
        }
    }

    debug!("listed {} folders", folders.len());
    Ok(folders)
}

/// Return the mailbox the server flags with the RFC 6154 SPECIAL-USE `\Drafts`
/// attribute, if any.
///
/// This is the most reliable, name- and language-agnostic way to locate the
/// Drafts folder: the server names the role directly, so a mailbox called
/// `Brouillons`, `Entwürfe`, `[Gmail]/Drafts`, or `INBOX.Drafts` all resolve
/// the same way without guessing. Returns `Ok(None)` on servers that don't
/// advertise SPECIAL-USE, so callers fall back to name-based detection.
pub async fn drafts_special_use_folder(
    client: &mut ImapClient,
) -> Result<Option<String>, ImapError> {
    drafts_special_use_folder_in(&mut client.session).await
}

/// [`drafts_special_use_folder`] over any transport, so the scripted-server
/// tests can drive it without TLS.
async fn drafts_special_use_folder_in<T>(
    session: &mut Session<T>,
) -> Result<Option<String>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    use async_imap::types::{Name, NameAttribute};
    // Read the whole reply before searching it. Stopping at the `\Drafts` line
    // leaves the rest of the LIST reply on the connection, and APPEND, which
    // reads exactly one response expecting its `+` continuation, gets a
    // leftover line instead and fails.
    let mailboxes: Vec<Name> = session
        .list(Some(""), Some("*"))
        .await
        .map_err(|e| ImapError::Protocol(format!("LIST (special-use) failed: {e}")))?
        .try_collect()
        .await
        .map_err(|e| ImapError::Protocol(format!("LIST parse error: {e}")))?;

    let name = mailboxes
        .iter()
        .find(|mailbox| {
            mailbox
                .attributes()
                .iter()
                .any(|attr| matches!(attr, NameAttribute::Drafts))
        })
        .map(|mailbox| mailbox.name().to_string());
    if let Some(name) = &name {
        debug!("SPECIAL-USE \\Drafts folder: {name}");
    }
    Ok(name)
}

/// The real folder for a name a user or agent typed. The common names
/// (`Sent`, `drafts`, `Junk`, `Trash`, `Archive`, `Starred`, any case) mean
/// the account's folder of that kind: see [`crate::provider::resolve_alias`].
/// Any other name passes through untouched, with no extra round trip.
pub async fn resolve_mailbox(client: &mut ImapClient, typed: &str) -> Result<String, ImapError> {
    resolve_mailbox_in(&mut client.session, typed).await
}

async fn resolve_mailbox_in<T>(session: &mut Session<T>, typed: &str) -> Result<String, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    use crate::provider::{canonical, folder_alias, resolve_alias};
    use async_imap::types::{Name, NameAttribute};

    let Some(alias) = folder_alias(typed) else {
        return Ok(typed.to_string());
    };
    if alias == canonical::INBOX {
        return Ok("INBOX".to_string());
    }
    let mailboxes: Vec<Name> = session
        .list(Some(""), Some("*"))
        .await
        .map_err(|e| ImapError::Protocol(format!("LIST command failed: {e}")))?
        .try_collect()
        .await
        .map_err(|e| ImapError::Protocol(format!("LIST parse error: {e}")))?;
    let roles: &[NameAttribute<'static>] = match alias {
        canonical::SENT => &[NameAttribute::Sent],
        canonical::DRAFTS => &[NameAttribute::Drafts],
        canonical::TRASH => &[NameAttribute::Trash],
        canonical::SPAM => &[NameAttribute::Junk],
        canonical::ARCHIVE => &[NameAttribute::Archive, NameAttribute::All],
        canonical::STARRED => &[NameAttribute::Flagged],
        _ => &[],
    };
    let special_use = roles.iter().find_map(|role| {
        mailboxes
            .iter()
            .find(|m| m.attributes().contains(role))
            .map(|m| m.name().to_string())
    });
    let names: Vec<String> = mailboxes.iter().map(|m| m.name().to_string()).collect();
    resolve_alias(typed, alias, &names, special_use.as_deref()).ok_or_else(|| {
        ImapError::Protocol(format!(
            "this account has no {typed} folder; `envelope folders` lists the folders it has"
        ))
    })
}

/// Fetch stats for a single folder via IMAP `STATUS (MESSAGES RECENT UNSEEN)`.
///
/// Unlike `fetch_inbox`, this does NOT `SELECT` the folder (which would cause
/// unsolicited responses on some servers); it uses the STATUS command which
/// is read-only and designed for this purpose. Suitable for sidebar rendering
/// where we want counts without switching the active mailbox.
pub async fn folder_stats(client: &mut ImapClient, folder: &str) -> Result<FolderStats, ImapError> {
    validate_imap_input(folder)?;

    let mailbox = client
        .session
        .status(folder, "(MESSAGES RECENT UNSEEN)")
        .await
        .map_err(|e| ImapError::Protocol(format!("STATUS {folder}: {e}")))?;

    Ok(FolderStats {
        folder: folder.to_string(),
        exists: mailbox.exists,
        recent: mailbox.recent,
        unseen: mailbox.unseen,
    })
}

/// Fetch stats for every folder in the account, returning one [`FolderStats`]
/// per folder (in the same order as `list_folders`). Folders that fail the
/// STATUS query are skipped with a warning rather than propagating the error.
pub async fn list_folder_stats(client: &mut ImapClient) -> Result<Vec<FolderStats>, ImapError> {
    let folders = list_folders(client).await?;
    let mut stats = Vec::with_capacity(folders.len());
    for folder in &folders {
        match folder_stats(client, folder).await {
            Ok(s) => stats.push(s),
            Err(e) => {
                warn!("folder_stats skipped {folder}: {e}");
                // Emit a zeroed entry so the sidebar still shows the folder name.
                stats.push(FolderStats {
                    folder: folder.clone(),
                    exists: 0,
                    recent: 0,
                    unseen: None,
                });
            }
        }
    }
    Ok(stats)
}

/// Fetch message summaries from a folder.
pub async fn fetch_inbox(
    client: &mut ImapClient,
    folder: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError> {
    fetch_inbox_in(&mut client.session, folder, limit).await
}

/// [`fetch_inbox`] over any transport, so the scripted-server tests can drive
/// it without TLS.
async fn fetch_inbox_in<T>(
    session: &mut Session<T>,
    folder: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mailbox = session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let exists = mailbox.exists;
    if exists == 0 {
        return Ok(Vec::new());
    }

    let start = if exists > limit {
        exists - limit + 1
    } else {
        1
    };
    let range = format!("{start}:{exists}");
    // A refused FETCH is an error, never an empty folder: `rule apply` and
    // `contacts import` would report the folder processed.
    Ok(
        seq_fetch_checked(session, folder, &range, FETCH_SUMMARY_DESCRIPTOR)
            .await?
            .into_iter()
            .filter_map(|fetch| fetch.summary)
            .collect(),
    )
}

/// Fetch message summaries after opening the folder read-only with IMAP
/// `EXAMINE`.
///
/// This returns the same envelope-only shape as [`fetch_inbox`] without
/// selecting the mailbox read-write. It is intended for dashboard and aggregate
/// views that only need list metadata and must not mutate mailbox state.
pub async fn fetch_folder_summaries_read_only(
    client: &mut ImapClient,
    folder: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError> {
    fetch_folder_summaries_read_only_in(&mut client.session, folder, limit).await
}

/// [`fetch_folder_summaries_read_only`] over any transport, so the
/// scripted-server tests can drive it without TLS.
async fn fetch_folder_summaries_read_only_in<T>(
    session: &mut Session<T>,
    folder: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let selected = examine_folder_info_in(session, folder).await?;
    if selected.exists == 0 || limit == 0 {
        return Ok(Vec::new());
    }

    let start = if selected.exists > limit {
        selected.exists - limit + 1
    } else {
        1
    };
    let range = format!("{start}:{}", selected.exists);
    // A refused FETCH is an error, never an empty folder: the dashboard
    // rewrites the folder's index from what this returns.
    Ok(
        seq_fetch_checked(session, folder, &range, FETCH_SUMMARY_DESCRIPTOR)
            .await?
            .into_iter()
            .filter_map(|fetch| fetch.summary)
            .collect(),
    )
}

/// A [`MessageSummary`] from one FETCH response's items. The provider spam
/// score comes from the peeked header fields `FETCH_SUMMARY_DESCRIPTOR`
/// requests, when the FETCH asked for them.
fn message_summary(
    uid: Option<u32>,
    flags: Vec<String>,
    size: Option<u32>,
    env: &imap_proto::types::Envelope<'_>,
    header: Option<&[u8]>,
) -> MessageSummary {
    MessageSummary {
        uid: uid.unwrap_or(0),
        message_id: env
            .message_id
            .as_ref()
            .map(|m| String::from_utf8_lossy(m).to_string()),
        from_addr: imap_envelope_addresses(&env.from),
        to_addr: imap_envelope_addresses(&env.to),
        subject: env
            .subject
            .as_ref()
            .map(|s| decode_rfc2047(s))
            .unwrap_or_default(),
        date: env
            .date
            .as_ref()
            .map(|d| String::from_utf8_lossy(d).to_string()),
        flags,
        size: size.unwrap_or(0),
        provider_spam: header.and_then(provider_spam_from_header_bytes),
    }
}

/// Decode RFC 2047 encoded words in IMAP ENVELOPE fields.
///
/// IMAP ENVELOPE returns subjects and addresses as raw bytes, which may
/// contain RFC 2047 encoded words like `=?utf-8?q?Hello_World?=` or
/// `=?utf-8?b?SGVsbG8=?=`. This function decodes them to plain text.
///
/// Handles:
/// - Q-encoding (quoted-printable variant for headers)
/// - B-encoding (base64)
/// - UTF-8 and ASCII charsets (most common in practice)
/// - Multiple encoded words separated by whitespace
///
/// For non-UTF-8 charsets (iso-8859-1, windows-1252, etc.), returns the
/// raw decoded bytes as lossy UTF-8 — imperfect but better than showing
/// `=?iso-8859-1?q?...?=` to the user.
pub fn decode_rfc2047(raw: &[u8]) -> String {
    let input = String::from_utf8_lossy(raw);

    // Fast path: no encoded words
    if !input.contains("=?") {
        return input.to_string();
    }

    let mut result = String::new();
    let mut remaining = input.as_ref();

    while let Some(start) = remaining.find("=?") {
        // Text before the encoded word
        result.push_str(&remaining[..start]);
        remaining = &remaining[start..];

        // Parse the RFC 2047 encoded word: =?charset?encoding?text?=
        //
        // We must locate the three `?` delimiters precisely rather than
        // searching for the first `?=` substring.  The naive `find("?=")`
        // approach fires on the `?=` formed by the `?` separator between
        // the encoding type and the encoded text when the text begins with
        // `=` (e.g. Q-encoded `=?UTF-8?Q?=C2=A1...?=` has `?=` at the
        // boundary between `Q` and `=C2`, not just at the closing `?=`).
        //
        // Algorithm: starting just past `=?`, walk forward to find:
        //   1. first  `?`  → end of charset
        //   2. second `?`  → end of encoding (single char, B or Q)
        //   3. closing `?=`→ end of encoded text
        if let Some(word) = parse_encoded_word(remaining) {
            let (charset, encoding_char, text, word_len) = word;
            remaining = &remaining[word_len..];

            // Strip whitespace between consecutive encoded words (RFC 2047 §6.2)
            if remaining.starts_with(' ') || remaining.starts_with('\t') {
                if remaining.trim_start().starts_with("=?") {
                    remaining = &remaining[remaining.find("=?").unwrap_or(0)..];
                }
            }

            let _ = charset; // TODO: proper charset conversion for non-UTF-8
            let decoded_bytes = match encoding_char.to_ascii_uppercase() {
                b'Q' => decode_q_encoding(text),
                b'B' => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .unwrap_or_else(|_| text.as_bytes().to_vec())
                }
                _ => text.as_bytes().to_vec(),
            };

            result.push_str(&String::from_utf8_lossy(&decoded_bytes));
        } else {
            // No valid encoded word at this position — emit as-is and advance
            result.push_str(remaining);
            remaining = "";
        }
    }

    result.push_str(remaining);
    result
}

/// Parse one RFC 2047 encoded word at the start of `s`.
///
/// Returns `(charset, encoding_byte, encoded_text, total_word_len)` or
/// `None` if `s` does not begin with a well-formed encoded word.
///
/// The format is `=?<charset>?<encoding>?<text>?=` where `<encoding>` is a
/// single byte (`B` or `Q`, case-insensitive) and `<text>` does not contain
/// `?` characters.  We locate the three `?` delimiters explicitly so that
/// any `?=` substring inside `<text>` (which cannot occur for B/Q, but may
/// occur in malformed input) does not cause premature termination.
fn parse_encoded_word(s: &str) -> Option<(&str, u8, &str, usize)> {
    // Must start with =?
    let rest = s.strip_prefix("=?")?;

    // Find first ? → end of charset
    let charset_end = rest.find('?')?;
    let charset = &rest[..charset_end];

    // After charset?, find second ? → end of encoding (must be exactly 1 byte)
    let after_charset = &rest[charset_end + 1..];
    let encoding_end = after_charset.find('?')?;
    if encoding_end != 1 {
        // Encoding must be a single character (B or Q)
        return None;
    }
    let encoding_char = after_charset.as_bytes()[0];

    // After encoding?, find closing ?= → end of encoded text
    let after_encoding = &after_charset[2..]; // skip "X?"
    let text_end = after_encoding.find("?=")?;
    let text = &after_encoding[..text_end];

    // Total consumed = "=?" + charset + "?" + encoding + "?" + text + "?="
    let total = 2 + charset_end + 1 + 1 + 1 + text_end + 2;
    Some((charset, encoding_char, text, total))
}

/// Decode Q-encoding (RFC 2047 variant of quoted-printable for headers).
///
/// - `_` → space
/// - `=XX` → byte with hex value XX
/// - Everything else → literal
fn decode_q_encoding(input: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                result.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < bytes.len() => {
                if let Ok(byte) =
                    u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16)
                {
                    result.push(byte);
                    i += 3;
                } else {
                    result.push(bytes[i]);
                    i += 1;
                }
            }
            other => {
                result.push(other);
                i += 1;
            }
        }
    }
    result
}

/// IMAP fetch descriptor used by `fetch_message`.
///
/// **Critical: must use `BODY.PEEK[]`, not `BODY[]`.** `BODY[]` auto-sets
/// the `\Seen` flag on the server as a side effect of fetching; `BODY.PEEK[]`
/// does not. The dashboard "read message" action uses this fetch, and
/// users expect messages to stay unread until they explicitly mark them.
///
/// If you change this constant, the `test_fetch_uses_body_peek` regression
/// test will fail. That's intentional — do not silently loosen this.
pub const FETCH_MESSAGE_DESCRIPTOR: &str = "(UID FLAGS BODY.PEEK[])";

/// Evidence collection must open source folders read-only.
pub const EVIDENCE_MAILBOX_OPEN_COMMAND: &str = "EXAMINE";

/// Full-message evidence capture descriptor.
///
/// This is intentionally identical to the backup raw fetch descriptor: UID and
/// metadata plus raw RFC822 bytes via BODY.PEEK[] so no \Seen mutation occurs.
pub const EVIDENCE_RAW_FETCH_DESCRIPTOR: &str = "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])";

/// Fetch a full message by UID, parsing the body with mail-parser.
///
/// Uses `BODY.PEEK[]` so reading a message does NOT auto-mark it as seen.
/// Call [`mark_seen`] explicitly when the user indicates they want the
/// message flagged as read.
pub async fn fetch_message(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<Option<Message>, ImapError> {
    Ok(fetch_message_with_raw(client, folder, uid)
        .await?
        .map(|(message, _)| message))
}

/// [`fetch_message`] plus the raw RFC822 bytes it parsed, for callers that
/// also scan the message (the threat engine). Same `BODY.PEEK[]` fetch.
///
/// The raw bytes are `None` when the message is over the whole-message cap
/// and was read part by part ([`Message::partial_fetch`]): there is no
/// complete message to scan.
pub async fn fetch_message_with_raw(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<Option<(Message, Option<Vec<u8>>)>, ImapError> {
    fetch_message_with_raw_in(&mut client.session, folder, uid).await
}

/// [`fetch_message_with_raw`] over any transport: `envelope code` holds a
/// bare session, and the scripted-server tests drive it without TLS.
pub async fn fetch_message_with_raw_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
) -> Result<Option<(Message, Option<Vec<u8>>)>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let uid_range = format!("{uid}");
    let expected_sizes = declared_raw_message_sizes_in(session, folder, &uid_range).await?;
    if let Some(declared_size) = oversize_declared(&expected_sizes, uid) {
        let message = fetch_message_parts_in(session, folder, uid, declared_size).await?;
        return Ok(message.map(|message| (message, None)));
    }
    for size in &expected_sizes {
        refuse_oversize_message(size)?;
    }
    // Read through the tagged completion before using the reply; a refused
    // FETCH is an error, never a message that is gone.
    let fetched = uid_fetch_checked(session, folder, &uid_range, FETCH_MESSAGE_DESCRIPTOR).await?;

    // Unsolicited FETCH updates for other messages share the reply; keep ours.
    let Some(fetch) = fetched.into_iter().find(|f| f.uid == Some(uid)) else {
        return Ok(None);
    };
    let fetched_uid = uid;
    let expected_size = expected_raw_message_size(&expected_sizes, fetched_uid)?;
    let body = fetch
        .body
        .ok_or_else(|| missing_body_protocol_error(folder, &uid_range, Some(fetched_uid)))?;
    validate_raw_message_body_size(fetched_uid, expected_size, &body)?;
    let Some(parsed) = mail_parser::MessageParser::default().parse(&body) else {
        return Ok(None);
    };

    let message = message_from_parsed(uid, fetch.flags, &parsed, &body, &parsed);
    Ok(Some((message, Some(body))))
}

/// Build a [`Message`] from its parsed header (`header`, whose raw bytes are
/// `header_bytes`) and its parsed content (`content`: the text/html bodies
/// and attachments). A whole-message read passes the same parse for both.
fn message_from_parsed(
    uid: u32,
    flags: Vec<String>,
    header: &mail_parser::Message<'_>,
    header_bytes: &[u8],
    content: &mail_parser::Message<'_>,
) -> Message {
    let from_addr = mp_first_address(header.from());
    let to_addrs = mp_all_addresses(header.to());
    let cc_addrs = mp_all_addresses(header.cc());
    // Keep the scalar fields as the first address for backward compatibility;
    // `to_addrs`/`cc_addrs` carry the complete recipient set.
    let to_addr = to_addrs.first().cloned().unwrap_or_default();
    let cc_addr = cc_addrs.first().cloned();

    let subject = header.subject().unwrap_or_default().to_string();
    let date = header.date().map(|d| d.to_rfc3339());
    let text_body = content.body_text(0).map(|t| t.to_string());
    let html_body = content.body_html(0).map(|h| h.to_string());
    let in_reply_to = header.in_reply_to().as_text().map(|s| s.to_string());
    let references = crate::threading::references_header(header);
    let message_id = header.message_id().map(|s| s.to_string());
    // Read the provider spam-scoring headers straight from the raw RFC822 so a
    // single code path handles both this full fetch and the summary FETCH.
    let provider_spam = provider_spam_from_header_bytes(header_bytes);

    let attachments: Vec<AttachmentMeta> = content
        .attachments()
        .map(|a| {
            let ct: Option<&mail_parser::ContentType> = a.content_type();
            AttachmentMeta {
                filename: a.attachment_name().unwrap_or("unnamed").to_string(),
                content_type: ingress::normalize_content_type(
                    &ct.map(|ct| {
                        let subtype = ct.subtype().unwrap_or("octet-stream");
                        format!("{}/{subtype}", ct.ctype())
                    })
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                ),
                size: a.len() as u64,
                content_id: a.content_id().map(|s: &str| s.to_string()),
            }
        })
        .collect();

    Message {
        uid,
        message_id,
        from_addr,
        to_addr,
        cc_addr,
        to_addrs,
        cc_addrs,
        subject,
        date,
        text_body,
        html_body,
        in_reply_to,
        references,
        flags,
        attachments,
        provider_spam,
        partial_fetch: None,
    }
}

/// The declared size of `uid` when it is over the whole-message cap. Such a
/// message is read part by part instead of being refused.
fn oversize_declared(sizes: &[RawMessageSize], uid: u32) -> Option<u32> {
    sizes
        .iter()
        .find(|s| s.uid == uid && s.size > ingress::MAX_RFC822_MESSAGE_BYTES)
        .map(|s| s.size)
}

/// A message's MIME tree, owned from its BODYSTRUCTURE. A `message/rfc822`
/// part stays one leaf: mail_parser treats it as one attachment.
#[derive(Debug)]
enum MimeNode {
    Multipart {
        subtype: String,
        children: Vec<MimeNode>,
    },
    Leaf(MimeLeaf),
}

#[derive(Debug, PartialEq)]
struct MimeLeaf {
    /// IMAP section path: `[1, 2]` is `BODY[1.2]`.
    section: Vec<u32>,
    /// Encoded size BODYSTRUCTURE reports.
    octets: u32,
    /// `text/*`, the only parts mail_parser returns as a text or HTML body.
    text: bool,
    /// Base64 transfer encoding.
    base64: bool,
}

impl MimeLeaf {
    /// Most bytes this part can decode to: base64 packs 3 bytes into 4
    /// characters, and line breaks and padding only lower the real size;
    /// every other transfer encoding decodes to at most its encoded size.
    fn decoded_size_bound(&self) -> u64 {
        if self.base64 {
            u64::from(self.octets) * 3 / 4
        } else {
            u64::from(self.octets)
        }
    }
}

impl MimeNode {
    fn from_bodystructure(bodystructure: &BodyStructure<'_>) -> MimeNode {
        // A single-part message's one part is section 1.
        let root = match bodystructure {
            BodyStructure::Multipart { .. } => Vec::new(),
            _ => vec![1],
        };
        Self::walk(bodystructure, root)
    }

    fn walk(node: &BodyStructure<'_>, section: Vec<u32>) -> MimeNode {
        match node {
            BodyStructure::Multipart { common, bodies, .. } => {
                // The subtype is written back into a header: keep it a token.
                let subtype: String = common
                    .ty
                    .subtype
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+'))
                    .collect::<String>()
                    .to_ascii_lowercase();
                MimeNode::Multipart {
                    subtype: if subtype.is_empty() {
                        "mixed".to_string()
                    } else {
                        subtype
                    },
                    children: bodies
                        .iter()
                        .zip(1..)
                        .map(|(child, n)| {
                            let mut child_section = section.clone();
                            child_section.push(n);
                            Self::walk(child, child_section)
                        })
                        .collect(),
                }
            }
            BodyStructure::Text { other, .. } => MimeNode::Leaf(MimeLeaf {
                section,
                octets: other.octets,
                text: true,
                base64: other.transfer_encoding == ContentEncoding::Base64,
            }),
            BodyStructure::Basic { other, .. } | BodyStructure::Message { other, .. } => {
                MimeNode::Leaf(MimeLeaf {
                    section,
                    octets: other.octets,
                    text: false,
                    base64: other.transfer_encoding == ContentEncoding::Base64,
                })
            }
        }
    }

    /// Parts in mail_parser's numbering: each node before its children, a
    /// multipart container as `None`.
    fn part_order<'a>(&'a self, out: &mut Vec<Option<&'a MimeLeaf>>) {
        match self {
            MimeNode::Multipart { children, .. } => {
                out.push(None);
                for child in children {
                    child.part_order(out);
                }
            }
            MimeNode::Leaf(leaf) => out.push(Some(leaf)),
        }
    }

    /// Write the message back out with each leaf's real MIME header and only
    /// the bodies in `bodies`; every other leaf is empty. The result stays
    /// small however large the attachments are, and mail_parser picks the
    /// text/html bodies and attachments from it exactly as it would from the
    /// whole message.
    fn write_skeleton(
        &self,
        headers: &HashMap<Vec<u32>, Vec<u8>>,
        bodies: &HashMap<Vec<u32>, Vec<u8>>,
        boundaries: &mut u32,
        out: &mut Vec<u8>,
    ) {
        match self {
            MimeNode::Multipart { subtype, children } => {
                *boundaries += 1;
                // "=_" cannot occur in base64 or quoted-printable content.
                let boundary = format!("=_envelope_part_{boundaries}");
                out.extend_from_slice(
                    format!("Content-Type: multipart/{subtype}; boundary=\"{boundary}\"\r\n\r\n")
                        .as_bytes(),
                );
                for child in children {
                    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                    child.write_skeleton(headers, bodies, boundaries, out);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            }
            MimeNode::Leaf(leaf) => {
                let header = headers
                    .get(&leaf.section)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let end = header
                    .iter()
                    .rposition(|b| !matches!(b, b'\r' | b'\n'))
                    .map_or(0, |i| i + 1);
                if end > 0 {
                    out.extend_from_slice(&header[..end]);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"\r\n");
                if let Some(body) = bodies.get(&leaf.section) {
                    out.extend_from_slice(body);
                }
            }
        }
    }
}

/// `1.2` for section path `[1, 2]`.
fn section_spec(section: &[u32]) -> String {
    section
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// What a part-by-part read learns before it fetches any body part.
struct MessageStructure {
    flags: Vec<String>,
    header: Vec<u8>,
    tree: MimeNode,
    /// Every leaf's MIME header, by section path.
    part_headers: HashMap<Vec<u32>, Vec<u8>>,
}

impl MessageStructure {
    fn part_order(&self) -> Vec<Option<&MimeLeaf>> {
        let mut order = Vec::new();
        self.tree.part_order(&mut order);
        order
    }

    fn skeleton(&self, bodies: &HashMap<Vec<u32>, Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        self.tree
            .write_skeleton(&self.part_headers, bodies, &mut 0, &mut out);
        out
    }
}

/// Parse a skeleton, checking mail_parser numbered the same parts the
/// BODYSTRUCTURE walk did so its part ids map to IMAP sections.
fn parse_skeleton<'x>(
    skeleton: &'x [u8],
    order: &[Option<&MimeLeaf>],
    uid: u32,
) -> Result<mail_parser::Message<'x>, ImapError> {
    let parsed = mail_parser::MessageParser::default()
        .parse(skeleton)
        .ok_or_else(|| {
            ImapError::Protocol(format!(
                "UID {uid}: the MIME structure rebuilt from BODYSTRUCTURE did not parse"
            ))
        })?;
    if parsed.parts.len() != order.len() {
        return Err(ImapError::Protocol(format!(
            "UID {uid}: BODYSTRUCTURE lists {} MIME parts but the rebuilt structure parsed as {}",
            order.len(),
            parsed.parts.len()
        )));
    }
    Ok(parsed)
}

/// Refuse to fetch a part over the cap: it is neither loaded nor truncated.
fn refuse_oversize_part(uid: u32, leaf: &MimeLeaf, what: &str) -> Result<(), ImapError> {
    if leaf.octets > ingress::MAX_RFC822_MESSAGE_BYTES {
        return Err(ImapError::Protocol(format!(
            "UID {uid} is over the whole-message fetch cap, and its {what} (part {}) is {} bytes, \
             over the {}-byte per-part cap too; refusing to load or truncate it",
            section_spec(&leaf.section),
            leaf.octets,
            ingress::MAX_RFC822_MESSAGE_BYTES
        )));
    }
    Ok(())
}

/// UID FETCH one message and return its response, `None` if the UID is gone.
/// A FETCH the server refuses or never finishes is an error.
async fn uid_fetch_one_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    query: &str,
) -> Result<Option<FetchedItems>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let fetched = uid_fetch_checked(session, folder, &uid.to_string(), query).await?;
    let Some(fetch) = fetched.into_iter().next() else {
        return Ok(None);
    };
    match fetch.uid {
        Some(fetched_uid) if fetched_uid == uid => Ok(Some(fetch)),
        Some(fetched_uid) => Err(ImapError::Protocol(format!(
            "UID FETCH {uid} returned unexpected UID {fetched_uid}"
        ))),
        None => Err(ImapError::Protocol(
            "UID FETCH returned message without UID".into(),
        )),
    }
}

/// `BODY.PEEK[<spec>]` ranged to one byte past `limit`, so an item over the
/// limit shows up as over it instead of being cut to fit. PEEK: never `\Seen`.
fn peek_item(spec: &str, limit: u32) -> String {
    format!("BODY.PEEK[{spec}]<0.{}>", u64::from(limit) + 1)
}

/// The bytes of one `BODY[<spec>]` item, refused when over `limit`.
fn section_bytes<'a>(
    fetch: &'a FetchedItems,
    uid: u32,
    spec: &str,
    path: &SectionPath,
    limit: u32,
) -> Result<&'a [u8], ImapError> {
    let bytes = fetch
        .section(path)
        .ok_or_else(|| ImapError::Protocol(format!("UID FETCH {uid} returned no BODY[{spec}]")))?;
    if bytes.len() as u64 > u64::from(limit) {
        return Err(ImapError::Protocol(format!(
            "UID {uid} part {spec} is over its {limit}-byte fetch limit; refusing to load or truncate it"
        )));
    }
    Ok(bytes)
}

/// Fetch `BODY.PEEK[<section>]` (or its `.MIME` header) for each section in
/// one command, each bounded to `limit` bytes, keyed by section path.
async fn fetch_part_sections_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    sections: &[&[u32]],
    mime: bool,
    limit: u32,
) -> Result<HashMap<Vec<u32>, Vec<u8>>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let spec = |section: &[u32]| {
        let spec = section_spec(section);
        if mime { format!("{spec}.MIME") } else { spec }
    };
    let items: Vec<String> = sections
        .iter()
        .map(|s| peek_item(&spec(s), limit))
        .collect();
    let fetch = uid_fetch_one_in(session, folder, uid, &format!("(UID {})", items.join(" ")))
        .await?
        .ok_or_else(|| {
            ImapError::Protocol(format!(
                "UID {uid} left {folder} during a part-by-part read"
            ))
        })?;
    sections
        .iter()
        .map(|section| {
            let path = SectionPath::Part(section.to_vec(), mime.then_some(MessageSection::Mime));
            let bytes = section_bytes(&fetch, uid, &spec(section), &path, limit)?;
            Ok((section.to_vec(), bytes.to_vec()))
        })
        .collect()
}

/// Flags, header, BODYSTRUCTURE and every leaf's MIME header of an over-cap
/// message: everything but its bodies.
async fn fetch_message_structure_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
) -> Result<Option<MessageStructure>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let query = format!(
        "(UID FLAGS BODYSTRUCTURE {})",
        peek_item("HEADER", ingress::MAX_RFC822_MESSAGE_BYTES)
    );
    let Some(mut fetch) = uid_fetch_one_in(session, folder, uid, &query).await? else {
        return Ok(None);
    };
    let tree = fetch
        .structure
        .take()
        .ok_or_else(|| ImapError::Protocol(format!("UID FETCH {uid} returned no BODYSTRUCTURE")))?;
    let header = section_bytes(
        &fetch,
        uid,
        "HEADER",
        &SectionPath::Full(MessageSection::Header),
        ingress::MAX_RFC822_MESSAGE_BYTES,
    )?
    .to_vec();
    let flags = fetch.flags;

    let part_headers = match &tree {
        // A single-part message's MIME header is the message header.
        MimeNode::Leaf(leaf) => HashMap::from([(leaf.section.clone(), header.clone())]),
        MimeNode::Multipart { .. } => {
            let mut order = Vec::new();
            tree.part_order(&mut order);
            let sections: Vec<&[u32]> = order
                .into_iter()
                .flatten()
                .map(|leaf| leaf.section.as_slice())
                .collect();
            fetch_part_sections_in(
                session,
                folder,
                uid,
                &sections,
                true,
                ingress::MAX_RFC822_MESSAGE_BYTES,
            )
            .await?
        }
    };
    Ok(Some(MessageStructure {
        flags,
        header,
        tree,
        part_headers,
    }))
}

/// Read an over-cap message part by part: its header, BODYSTRUCTURE, MIME
/// part headers and the text/html body parts, never an attachment's bytes.
/// A text body part itself over the cap is refused rather than truncated.
async fn fetch_message_parts_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    declared_size: u32,
) -> Result<Option<Message>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let Some(structure) = fetch_message_structure_in(session, folder, uid).await? else {
        return Ok(None);
    };
    let order = structure.part_order();
    let body_leaves: Vec<&MimeLeaf> = {
        let skeleton = structure.skeleton(&HashMap::new());
        let parsed = parse_skeleton(&skeleton, &order, uid)?;
        let mut leaves: Vec<&MimeLeaf> = Vec::new();
        for id in [parsed.text_body.first(), parsed.html_body.first()]
            .into_iter()
            .flatten()
        {
            if let Some(leaf) = order[*id].filter(|leaf| leaf.text)
                && !leaves.contains(&leaf)
            {
                leaves.push(leaf);
            }
        }
        leaves
    };
    for leaf in &body_leaves {
        refuse_oversize_part(uid, leaf, "text body")?;
    }
    let bodies = if body_leaves.is_empty() {
        HashMap::new()
    } else {
        let sections: Vec<&[u32]> = body_leaves.iter().map(|l| l.section.as_slice()).collect();
        fetch_part_sections_in(
            session,
            folder,
            uid,
            &sections,
            false,
            ingress::MAX_RFC822_MESSAGE_BYTES,
        )
        .await?
    };

    let skeleton = structure.skeleton(&bodies);
    let content = parse_skeleton(&skeleton, &order, uid)?;
    let Some(header) = mail_parser::MessageParser::default().parse(structure.header.as_slice())
    else {
        return Ok(None);
    };
    let mut message = message_from_parsed(
        uid,
        structure.flags.clone(),
        &header,
        &structure.header,
        &content,
    );
    for (meta, id) in message.attachments.iter_mut().zip(&content.attachments) {
        if let Some(leaf) = order[*id] {
            meta.size = u64::from(leaf.octets);
        }
    }
    message.partial_fetch = Some(PartialFetch {
        declared_size,
        fetch_cap: ingress::MAX_RFC822_MESSAGE_BYTES,
        attachment_sizes: "encoded_octets".to_string(),
    });
    Ok(Some(message))
}

/// Download one attachment of an over-cap message: fetch only its part, and
/// decode it through the same mail_parser path as a whole-message download.
///
/// The bound is the decoded attachment limit whole-message downloads apply.
/// A part whose encoded size could decode past it is refused before any byte
/// is fetched; the fetch is bounded to the declared encoded size; and the
/// decoded length is checked again after decoding.
async fn download_attachment_part_in<T>(
    session: &mut Session<T>,
    uid: u32,
    filename: &str,
    folder: &str,
) -> Result<DownloadedAttachment, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let Some(structure) = fetch_message_structure_in(session, folder, uid).await? else {
        return Err(ImapError::NotFound(uid));
    };
    let order = structure.part_order();
    let found = {
        let skeleton = structure.skeleton(&HashMap::new());
        let parsed = parse_skeleton(&skeleton, &order, uid)?;
        parsed
            .attachments
            .iter()
            .copied()
            .find(|&id| parsed.parts[id].attachment_name().unwrap_or("unnamed") == filename)
    };
    let Some((id, leaf)) = found.and_then(|id| order[id].map(|leaf| (id, leaf))) else {
        return Err(ImapError::Protocol(format!(
            "attachment '{filename}' not found in UID {uid}"
        )));
    };
    let decoded_bound = leaf.decoded_size_bound();
    if decoded_bound > ingress::MAX_ATTACHMENT_BYTES as u64 {
        return Err(ImapError::Protocol(format!(
            "attachment fetch refused for UID {uid}: {filename:?} (part {}) is {} encoded bytes, \
             which can decode to {decoded_bound} bytes, over the {}-byte attachment limit; \
             nothing was fetched",
            section_spec(&leaf.section),
            leaf.octets,
            ingress::MAX_ATTACHMENT_BYTES
        )));
    }
    let bodies = fetch_part_sections_in(
        session,
        folder,
        uid,
        &[leaf.section.as_slice()],
        false,
        leaf.octets,
    )
    .await?;

    let skeleton = structure.skeleton(&bodies);
    let parsed = parse_skeleton(&skeleton, &order, uid)?;
    let message_id = crate::threat::sole_message_id(&structure.header);
    downloaded_attachment(uid, &parsed.parts[id], message_id, None)
}

/// Raw RFC822 bytes of one message, opened with `EXAMINE` and fetched with
/// `BODY.PEEK[]`: scanning never sets `\Seen` or mutates the mailbox.
pub async fn fetch_raw_message(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<Option<Vec<u8>>, ImapError> {
    examine_folder_info(client, folder).await?;
    let mut messages =
        fetch_raw_messages_selected_uid_set(client, folder, &uid.to_string()).await?;
    Ok(messages
        .iter()
        .position(|m| m.uid == uid)
        .map(|i| messages.swap_remove(i).rfc822))
}

/// Append a message to a folder with the given flags.
///
/// `flags` should be in IMAP format, e.g. `"(\\Draft \\Seen)"`.
pub async fn append_message(
    client: &mut ImapClient,
    folder: &str,
    flags: &str,
    rfc822: &[u8],
) -> Result<(), ImapError> {
    append_message_with_date(client, folder, flags, None, rfc822).await
}

/// Append a raw RFC822 message to a folder with flags and optional INTERNALDATE.
pub async fn append_message_with_date(
    client: &mut ImapClient,
    folder: &str,
    flags: &str,
    internal_date: Option<DateTime<FixedOffset>>,
    rfc822: &[u8],
) -> Result<(), ImapError> {
    validate_imap_input(folder)?;
    let date = internal_date.map(|d| d.format("%d-%b-%Y %H:%M:%S %z").to_string());

    client
        .session
        .append(folder, Some(flags), date.as_deref(), rfc822)
        .await
        .map_err(|e| ImapError::Protocol(format!("APPEND to {folder}: {e}")))?;

    debug!("appended message to {folder} ({} bytes)", rfc822.len());
    Ok(())
}

/// Select a folder and return migration-relevant mailbox metadata.
pub async fn select_folder_info(
    client: &mut ImapClient,
    folder: &str,
) -> Result<SelectedMailbox, ImapError> {
    select_folder_info_in(&mut client.session, folder).await
}

async fn select_folder_info_in<T>(
    session: &mut Session<T>,
    folder: &str,
) -> Result<SelectedMailbox, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    let mailbox = session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    Ok(SelectedMailbox {
        exists: mailbox.exists,
        uid_validity: mailbox.uid_validity,
        uid_next: mailbox.uid_next,
    })
}

/// Open a folder read-only via IMAP `EXAMINE` and return the same metadata
/// as `select_folder_info`.
///
/// `EXAMINE` is identical to `SELECT` except the mailbox is opened read-only
/// for the lifetime of the selected state — the server will not mutate
/// `\Recent` or set `\Seen` on subsequent fetches, and any `STORE`/`APPEND`
/// in this session is rejected. Backup export uses this so a source mailbox
/// can never be mutated by Envelope while we're reading it.
pub async fn examine_folder_info(
    client: &mut ImapClient,
    folder: &str,
) -> Result<SelectedMailbox, ImapError> {
    examine_folder_info_in(&mut client.session, folder).await
}

async fn examine_folder_info_in<T>(
    session: &mut Session<T>,
    folder: &str,
) -> Result<SelectedMailbox, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    let mailbox = session
        .examine(folder)
        .await
        .map_err(|e| command_error(format!("EXAMINE {folder}"), e))?;

    Ok(SelectedMailbox {
        exists: mailbox.exists,
        uid_validity: mailbox.uid_validity,
        uid_next: mailbox.uid_next,
    })
}

/// Map a failed IMAP command. A dead connection (an I/O error, or the stream
/// ending) is `Connection` so a caller can reconnect; anything the server
/// answered stays `Protocol`.
fn command_error(context: String, e: async_imap::error::Error) -> ImapError {
    match e {
        async_imap::error::Error::Io(_) | async_imap::error::Error::ConnectionLost => {
            ImapError::Connection(format!("{context}: {e}"))
        }
        _ => ImapError::Protocol(format!("{context}: {e}")),
    }
}

/// `UID SEARCH <criterion>` in the folder the session has open, read to its
/// tagged reply; the UIDs come back ascending, each once.
///
/// async-imap's `uid_search` stops at the tagged reply whatever its status,
/// and at a dropped connection, so a NO, a BAD or a cut-off search came back
/// as no match, or a short one. This sends the command itself and fails
/// unless the server completes it OK with the SEARCH response RFC 3501
/// requires.
async fn uid_search_checked<T>(
    session: &mut Session<T>,
    criterion: &str,
) -> Result<Vec<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    uid_search_response(session, criterion)
        .await?
        .ok_or_else(|| {
            ImapError::Protocol(format!(
                "UID SEARCH {criterion}: the server said OK but sent no SEARCH response"
            ))
        })
}

/// [`uid_search_checked`], with `None` for a search the server completed OK
/// without a SEARCH response.
async fn uid_search_response<T>(
    session: &mut Session<T>,
    criterion: &str,
) -> Result<Option<Vec<u32>>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let label = format!("UID SEARCH {criterion}");
    let tag = session
        .run_command(&label)
        .await
        .map_err(|e| command_error(label.clone(), e))?;
    let mut found: Option<Vec<u32>> = None;
    loop {
        let response = session
            .read_response()
            .await
            .ok_or_else(|| {
                ImapError::Connection(format!("{label}: connection lost before the tagged reply"))
            })?
            .map_err(|e| ImapError::Connection(format!("{label}: {e}")))?;
        match response.parsed() {
            imap_proto::Response::MailboxData(imap_proto::MailboxDatum::Search(uids)) => {
                found.get_or_insert_with(Vec::new).extend(uids);
            }
            imap_proto::Response::Done {
                tag: done_tag,
                status,
                code,
                information,
            } if *done_tag == tag => {
                if *status != imap_proto::Status::Ok {
                    return Err(refused(
                        &label,
                        status,
                        code.as_ref(),
                        information.as_deref(),
                    ));
                }
                return Ok(found.map(|mut uids| {
                    uids.sort_unstable();
                    uids.dedup();
                    uids
                }));
            }
            _ => {}
        }
    }
}

/// `UID FETCH <uid_set> <items>` in `folder`, which the session has open,
/// read to its tagged reply.
///
/// async-imap's `uid_fetch` stream ends at the tagged reply whatever its
/// status, and at a dropped connection, so a NO, a BAD or a cut-off fetch
/// came back as an empty or short answer. This sends the command itself, as
/// [`uid_search_checked`] does, and fails unless the server completes it OK.
/// Every FETCH response comes back, unsolicited ones (another client's flag
/// change) included; callers keep the UIDs they asked for.
async fn uid_fetch_checked<T>(
    session: &mut Session<T>,
    folder: &str,
    uid_set: &str,
    items: &str,
) -> Result<Vec<FetchedItems>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    fetch_checked(
        session,
        &format!("UID FETCH {folder} {uid_set}"),
        &format!("UID FETCH {uid_set} {items}"),
    )
    .await
}

/// `FETCH <range> <items>` by sequence number in `folder`, which the session
/// has open, read to its tagged reply as [`uid_fetch_checked`] reads it.
async fn seq_fetch_checked<T>(
    session: &mut Session<T>,
    folder: &str,
    range: &str,
    items: &str,
) -> Result<Vec<FetchedItems>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    fetch_checked(
        session,
        &format!("FETCH {folder} {range}"),
        &format!("FETCH {range} {items}"),
    )
    .await
}

/// Send `command`, a FETCH, and read every response to its tagged reply;
/// anything but a tagged OK fails as `label`.
async fn fetch_checked<T>(
    session: &mut Session<T>,
    label: &str,
    command: &str,
) -> Result<Vec<FetchedItems>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let tag = session
        .run_command(command)
        .await
        .map_err(|e| command_error(label.to_string(), e))?;
    let mut fetched = Vec::new();
    loop {
        let response = session
            .read_response()
            .await
            .ok_or_else(|| {
                ImapError::Connection(format!("{label}: connection lost before the tagged reply"))
            })?
            .map_err(|e| ImapError::Connection(format!("{label}: {e}")))?;
        match response.parsed() {
            imap_proto::Response::Fetch(_, items) => {
                fetched.push(FetchedItems::from_items(items));
            }
            imap_proto::Response::Done {
                tag: done_tag,
                status,
                code,
                information,
            } if *done_tag == tag => {
                if *status != imap_proto::Status::Ok {
                    return Err(refused(
                        label,
                        status,
                        code.as_ref(),
                        information.as_deref(),
                    ));
                }
                return Ok(fetched);
            }
            _ => {}
        }
    }
}

/// The error for a command the server ended with a tagged status other than
/// OK, carrying the server's own words.
fn refused(
    label: &str,
    status: &imap_proto::Status,
    code: Option<&imap_proto::ResponseCode<'_>>,
    information: Option<&str>,
) -> ImapError {
    let status = match status {
        imap_proto::Status::Ok => "OK",
        imap_proto::Status::No => "NO",
        imap_proto::Status::Bad => "BAD",
        imap_proto::Status::PreAuth => "PREAUTH",
        imap_proto::Status::Bye => "BYE",
    };
    let code = code.map(|c| format!("[{c:?}] ")).unwrap_or_default();
    ImapError::Protocol(format!(
        "{label}: the server refused it: {status} {code}{}",
        information.unwrap_or_default()
    ))
}

/// One FETCH response read by [`fetch_checked`], copied out of the reply as
/// async-imap's `Fetch` accessors read it. That type can only be built by
/// async-imap's own stream, the one that drops the tagged status.
#[derive(Debug, Default)]
struct FetchedItems {
    uid: Option<u32>,
    size: Option<u32>,
    /// In the index spelling (`Seen`, `Custom("$Label")`).
    flags: Vec<String>,
    internal_date: Option<DateTime<FixedOffset>>,
    /// From ENVELOPE and the header section; `None` without ENVELOPE, as in
    /// an unsolicited flag update.
    summary: Option<MessageSummary>,
    /// `BODY[HEADER]` or `BODY[HEADER.FIELDS (…)]`, which imap-proto parses
    /// to the same section.
    header: Option<Vec<u8>>,
    /// `BODY[]`, whole or partial.
    body: Option<Vec<u8>>,
    /// The BODYSTRUCTURE, as a part-by-part read walks it.
    structure: Option<MimeNode>,
    /// `BODY[<part>]` and `BODY[<part>.MIME]` items: the part's section
    /// path, whether the item is its MIME header, and the bytes.
    parts: Vec<(Vec<u32>, bool, Vec<u8>)>,
}

impl FetchedItems {
    fn from_items(items: &[imap_proto::types::AttributeValue<'_>]) -> Self {
        use imap_proto::types::AttributeValue;
        let mut fetched = FetchedItems::default();
        let mut envelope = None;
        for item in items {
            match item {
                AttributeValue::Uid(uid) => fetched.uid = Some(*uid),
                AttributeValue::Rfc822Size(size) => fetched.size = Some(*size),
                AttributeValue::Flags(flags) => fetched.flags.extend(
                    flags
                        .iter()
                        .map(|f| format!("{:?}", async_imap::types::Flag::from(f.as_ref()))),
                ),
                AttributeValue::InternalDate(date) => {
                    fetched.internal_date =
                        DateTime::parse_from_str(date, "%d-%b-%Y %H:%M:%S %z").ok();
                }
                AttributeValue::Envelope(found) => envelope = Some(&**found),
                AttributeValue::BodySection {
                    section: Some(SectionPath::Full(MessageSection::Header)),
                    data: Some(header),
                    ..
                }
                | AttributeValue::Rfc822Header(Some(header)) => {
                    fetched.header = Some(header.to_vec());
                }
                AttributeValue::BodySection {
                    section: None,
                    data: Some(body),
                    ..
                }
                | AttributeValue::Rfc822(Some(body)) => fetched.body = Some(body.to_vec()),
                AttributeValue::BodySection {
                    section: Some(SectionPath::Part(part, kind)),
                    data: Some(data),
                    ..
                } => match kind {
                    None => fetched.parts.push((part.clone(), false, data.to_vec())),
                    Some(MessageSection::Mime) => {
                        fetched.parts.push((part.clone(), true, data.to_vec()))
                    }
                    Some(_) => {}
                },
                AttributeValue::BodyStructure(structure) => {
                    fetched.structure = Some(MimeNode::from_bodystructure(structure));
                }
                _ => {}
            }
        }
        fetched.summary = envelope.map(|envelope| {
            message_summary(
                fetched.uid,
                fetched.flags.clone(),
                fetched.size,
                envelope,
                fetched.header.as_deref(),
            )
        });
        fetched
    }

    /// The `BODY[<section>]` item, as async-imap's `Fetch::section` finds it,
    /// for the sections the part-by-part read asks for.
    fn section(&self, section: &SectionPath) -> Option<&[u8]> {
        let (part, mime) = match section {
            SectionPath::Full(MessageSection::Header) => return self.header.as_deref(),
            SectionPath::Part(part, None) => (part, false),
            SectionPath::Part(part, Some(MessageSection::Mime)) => (part, true),
            _ => return None,
        };
        self.parts
            .iter()
            .find(|(p, m, _)| p == part && *m == mime)
            .map(|(_, _, data)| data.as_slice())
    }
}

/// Evidence-specific wrapper around EXAMINE for readability at call sites.
pub async fn examine_folder_for_evidence(
    client: &mut ImapClient,
    folder: &str,
) -> Result<SelectedMailbox, ImapError> {
    examine_folder_info(client, folder).await
}

/// Create a folder if it does not already exist.
pub async fn create_folder_if_missing(
    client: &mut ImapClient,
    folder: &str,
) -> Result<(), ImapError> {
    validate_imap_input(folder)?;
    let folders = list_folders(client).await?;
    if folders.iter().any(|f| f == folder) {
        return Ok(());
    }
    client
        .session
        .create(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("CREATE {folder}: {e}")))?;
    Ok(())
}

/// Return whether a folder currently exists without creating it.
pub async fn folder_exists(client: &mut ImapClient, folder: &str) -> Result<bool, ImapError> {
    validate_imap_input(folder)?;
    let folders = list_folders(client).await?;
    Ok(folders.iter().any(|f| f == folder))
}

/// Fetch all raw messages from a folder without marking them seen.
pub async fn fetch_raw_messages(
    client: &mut ImapClient,
    folder: &str,
) -> Result<Vec<RawMessage>, ImapError> {
    let selected = select_folder_info(client, folder).await?;
    if selected.exists == 0 {
        return Ok(Vec::new());
    }

    let uid_sets = if let Some(last_uid) = selected.last_uid() {
        crate::migrate::uid_range_batches(1, last_uid, crate::migrate::DEFAULT_BATCH_SIZE)
    } else {
        let uids = list_selected_uids(client).await?;
        crate::migrate::uid_sequence_set_batches(&uids, crate::migrate::DEFAULT_BATCH_SIZE)
    };

    let mut out = Vec::new();
    for uid_set in uid_sets {
        out.extend(fetch_raw_messages_selected_uid_set(client, folder, &uid_set).await?);
    }
    Ok(out)
}

/// Return all UIDs in the currently selected mailbox.
pub async fn list_selected_uids(client: &mut ImapClient) -> Result<Vec<u32>, ImapError> {
    list_selected_uids_in(&mut client.session).await
}

/// [`list_selected_uids`] over any transport: `watch` holds a bare session,
/// and the scripted-server tests drive it without TLS.
pub async fn list_selected_uids_in<T>(session: &mut Session<T>) -> Result<Vec<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    uid_search_checked(session, "ALL").await
}

/// The UIDs above `after` in the selected mailbox, ascending, read as
/// [`list_selected_uids_in`] reads them: a refused search is an error, never
/// "nothing new". `n:*` matches the highest message even when `n` is past
/// it, so UIDs at or below `after` are dropped.
pub async fn list_selected_uids_after_in<T>(
    session: &mut Session<T>,
    after: u32,
) -> Result<Vec<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let criterion = format!("UID {}:*", after.saturating_add(1));
    let uids = uid_search_checked(session, &criterion).await?;
    Ok(uids.into_iter().filter(|uid| *uid > after).collect())
}

/// Fetch a batch of raw messages from the currently selected folder.
///
/// Every body fetch is preceded by RFC822.SIZE. Servers that omit a declared
/// size are refused rather than causing an unbounded allocation.
pub async fn preflight_raw_message_sizes_selected_uid_set(
    client: &mut ImapClient,
    folder: &str,
    uid_set: &str,
) -> Result<Vec<RawMessageSize>, ImapError> {
    validate_imap_input(folder)?;
    validate_uid_set(uid_set)?;
    let sizes = declared_raw_message_sizes_in(&mut client.session, folder, uid_set).await?;
    for size in &sizes {
        refuse_oversize_message(size)?;
    }
    Ok(sizes)
}

/// Refuse a whole-message fetch whose declared RFC822.SIZE is over the cap.
fn refuse_oversize_message(size: &RawMessageSize) -> Result<(), ImapError> {
    ingress::validate_rfc822_size(size.size).map_err(|reason| {
        ImapError::Protocol(format!(
            "attachment/message fetch refused for UID {}: {reason}",
            size.uid
        ))
    })
}

/// Declared RFC822.SIZE of each message in `uid_set`, before any cap is
/// applied. A server that omits the size is refused.
async fn declared_raw_message_sizes_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid_set: &str,
) -> Result<Vec<RawMessageSize>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    // Read the whole reply, to its tagged OK, before validating it: a refused
    // FETCH is an error, never a set of messages that are gone, and a refusal
    // below does not leave the rest of the reply on the connection.
    let fetched = uid_fetch_checked(session, folder, uid_set, "(UID RFC822.SIZE)").await?;
    let mut sizes = Vec::new();
    for fetch in fetched {
        let uid = fetch.uid.ok_or_else(|| {
            ImapError::Protocol("UID FETCH size response without UID".to_string())
        })?;
        // Servers (Gmail) interleave unsolicited FETCH updates for other
        // messages, which carry no RFC822.SIZE; only the UIDs asked for count.
        if !uid_set_contains(uid_set, uid) {
            continue;
        }
        let size = fetch.size.ok_or_else(|| {
            ImapError::Protocol(format!(
                "attachment/message fetch refused for UID {uid}: server omitted RFC822.SIZE"
            ))
        })?;
        sizes.push(RawMessageSize { uid, size });
    }
    Ok(sizes)
}

/// Fetch a batch of raw messages from the currently selected folder.
///
/// Every body fetch is preceded by RFC822.SIZE. Servers that omit a declared
/// size are refused rather than causing an unbounded allocation.
pub async fn fetch_raw_messages_selected_uid_set(
    client: &mut ImapClient,
    folder: &str,
    uid_set: &str,
) -> Result<Vec<RawMessage>, ImapError> {
    validate_imap_input(folder)?;
    validate_uid_set(uid_set)?;
    let expected_sizes =
        preflight_raw_message_sizes_selected_uid_set(client, folder, uid_set).await?;
    fetch_raw_messages_selected_uid_set_preflighted(client, folder, uid_set, &expected_sizes).await
}

/// Fetch a batch after the caller has already obtained and bounded its exact
/// RFC822.SIZE values. Evidence collection uses this to cap the aggregate before
/// any raw body fetch, without issuing a second size preflight.
pub async fn fetch_raw_messages_selected_uid_set_preflighted(
    client: &mut ImapClient,
    folder: &str,
    uid_set: &str,
    expected_sizes: &[RawMessageSize],
) -> Result<Vec<RawMessage>, ImapError> {
    fetch_raw_messages_preflighted_in(&mut client.session, folder, uid_set, expected_sizes).await
}

/// [`fetch_raw_messages_selected_uid_set_preflighted`] over any transport, so
/// the scripted-server tests can drive it without TLS.
async fn fetch_raw_messages_preflighted_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid_set: &str,
    expected_sizes: &[RawMessageSize],
) -> Result<Vec<RawMessage>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    validate_uid_set(uid_set)?;

    // Read the whole reply, to its tagged OK, before validating it: a refused
    // FETCH is an error, never an empty batch, and a refusal below does not
    // leave the rest of the reply on the connection. Consuming `fetched` by
    // value moves each body out, so peak memory stays at one batch of bodies.
    let fetched =
        uid_fetch_checked(session, folder, uid_set, EVIDENCE_RAW_FETCH_DESCRIPTOR).await?;
    let mut out = Vec::new();
    for fetch in fetched {
        let uid = fetch
            .uid
            .ok_or_else(|| ImapError::Protocol("UID FETCH returned message without UID".into()))?;
        let body = fetch
            .body
            .ok_or_else(|| missing_body_protocol_error(folder, uid_set, Some(uid)))?;
        let expected_size = expected_raw_message_size(expected_sizes, uid)?;
        validate_raw_message_body_size(uid, expected_size, &body)?;
        if let Some(response_size) = fetch.size
            && response_size != expected_size
        {
            return Err(ImapError::Protocol(format!(
                "UID FETCH size changed for UID {uid}: preflight {expected_size}, body response {response_size}"
            )));
        }
        let message_id = mail_parser::MessageParser::default()
            .parse(&body)
            .and_then(|m| m.message_id().map(|s| s.to_string()));
        out.push(RawMessage {
            uid,
            message_id,
            flags: fetch.flags,
            internal_date: fetch.internal_date,
            size: expected_size,
            rfc822: body,
        });
    }
    Ok(out)
}

fn expected_raw_message_size(
    expected_sizes: &[RawMessageSize],
    uid: u32,
) -> Result<u32, ImapError> {
    expected_sizes
        .iter()
        .find(|size| size.uid == uid)
        .map(|size| size.size)
        .ok_or_else(|| {
            ImapError::Protocol(format!(
                "UID FETCH returned UID {uid} that was absent from RFC822.SIZE preflight"
            ))
        })
}

/// Verify that a raw body exactly matches its preflight metadata before a MIME
/// parser or evidence writer sees it. A size declaration is not merely a hint:
/// accepting a truncated or changed body would make raw evidence dishonest.
fn validate_raw_message_body_size(
    uid: u32,
    expected_size: u32,
    body: &[u8],
) -> Result<(), ImapError> {
    let actual_size = u32::try_from(body.len()).map_err(|_| {
        ImapError::Protocol(format!(
            "UID FETCH body for UID {uid} exceeds the RFC822.SIZE representable range"
        ))
    })?;
    ingress::validate_rfc822_size(actual_size).map_err(|reason| {
        ImapError::Protocol(format!("UID FETCH body refused for UID {uid}: {reason}"))
    })?;
    if actual_size != expected_size {
        return Err(ImapError::Protocol(format!(
            "UID FETCH body size mismatch for UID {uid}: preflight {expected_size}, received {actual_size}"
        )));
    }
    Ok(())
}

/// Build a protocol error for a UID FETCH response that has no `BODY.PEEK[]`
/// section. Migration must surface this rather than silently under-counting —
/// every fetched UID has to round-trip a body or fail loudly.
pub(crate) fn missing_body_protocol_error(
    folder: &str,
    uid_set: &str,
    uid: Option<u32>,
) -> ImapError {
    let location = match uid {
        Some(uid) => format!("UID {uid}"),
        None => "unknown UID".to_string(),
    };
    ImapError::Protocol(format!(
        "UID FETCH {folder} {uid_set} returned no BODY.PEEK[] for {location}"
    ))
}

/// Fetch only recent headers after opening a mailbox read-only with EXAMINE.
pub async fn peek_folder_headers_read_only(
    client: &mut ImapClient,
    folder: &str,
    limit: u32,
) -> Result<Vec<PeekHeaderSummary>, ImapError> {
    let selected = examine_folder_info(client, folder).await?;
    if selected.exists == 0 || limit == 0 {
        return Ok(Vec::new());
    }

    let limit = limit.min(25);
    let start = if selected.exists > limit {
        selected.exists - limit + 1
    } else {
        1
    };
    let range = format!("{start}:{}", selected.exists);
    let messages = client
        .session
        .fetch(&range, QUICKSTART_PEEK_FETCH_DESCRIPTOR)
        .await
        .map_err(|e| ImapError::Protocol(format!("FETCH {range} HEADER: {e}")))?;

    let mut out = Vec::new();
    let mut stream = messages;
    while let Some(item) = stream.next().await {
        let fetch = item.map_err(|e| ImapError::Protocol(format!("FETCH parse error: {e}")))?;
        let uid = fetch.uid.unwrap_or(0);
        let (from_addr, subject, date) = fetch
            .body()
            .and_then(|body| mail_parser::MessageParser::default().parse(body))
            .map(|parsed| {
                let from = parsed
                    .from()
                    .and_then(|a| a.first())
                    .and_then(|a| a.address())
                    .map(|s| s.to_string());
                let subject = parsed.subject().map(|s| s.to_string());
                let date = parsed.date().map(|d| d.to_rfc3339());
                (from, subject, date)
            })
            .unwrap_or((None, None, None));
        out.push(PeekHeaderSummary {
            uid,
            from_addr,
            subject,
            date,
        });
    }
    out.sort_by(|a, b| b.uid.cmp(&a.uid));
    Ok(out)
}

/// Fetch only migration-planning headers for a batch of source UIDs.
pub async fn fetch_message_headers_selected_uid_set(
    client: &mut ImapClient,
    folder: &str,
    uid_set: &str,
) -> Result<Vec<MessageHeader>, ImapError> {
    fetch_message_headers_in(&mut client.session, folder, uid_set).await
}

/// [`fetch_message_headers_selected_uid_set`] over any transport, so the
/// scripted-server tests can drive it without TLS.
async fn fetch_message_headers_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid_set: &str,
) -> Result<Vec<MessageHeader>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    validate_uid_set(uid_set)?;

    // Read the whole reply, to its tagged OK, before validating it: a refused
    // FETCH is an error, never "no such message" (the draft and migrate
    // lookups append a copy when they find none), and a refusal below does
    // not leave the rest of the reply on the connection.
    let fetched = uid_fetch_checked(
        session,
        folder,
        uid_set,
        "(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
    )
    .await?;
    let mut out = Vec::new();
    for fetch in fetched {
        let uid = fetch
            .uid
            .ok_or_else(|| ImapError::Protocol("UID FETCH returned message without UID".into()))?;
        // `BODY.PEEK[HEADER.FIELDS (…)]` responses parse to
        // `SectionPath::Full(MessageSection::Header)`, the `header` item.
        let message_id = fetch
            .header
            .as_deref()
            .and_then(parse_message_id_from_header_section);
        out.push(MessageHeader {
            uid,
            message_id,
            size: fetch.size,
        });
    }
    Ok(out)
}

/// Parse the Message-ID from the raw bytes of a
/// `BODY[HEADER.FIELDS (MESSAGE-ID)]` FETCH section (header lines terminated
/// by an empty line). Returns the id as mail_parser normalizes it (angle
/// brackets stripped), or `None` when the section carries no parseable
/// Message-ID.
pub fn parse_message_id_from_header_section(section: &[u8]) -> Option<String> {
    mail_parser::MessageParser::default()
        .parse(section)
        .and_then(|m| m.message_id().map(str::to_string))
}

/// Extract the first value of header `name` from a raw RFC822 header block,
/// unfolding folded continuation lines. Case-insensitive on the field name;
/// scanning stops at the blank line that ends the header block, so passing a
/// full message body only reads its top-level headers.
///
/// Central helper so the full-message and summary FETCH paths read the same
/// headers the same way.
pub fn header_value_from_bytes(section: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(section);
    // `Some(value)` while accumulating the target header's (possibly folded)
    // value; stays `None` until the first matching header line is seen.
    let mut capturing: Option<String> = None;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break; // end of the header block
        }
        if line.starts_with([' ', '\t']) {
            // Folded continuation — only meaningful while reading the target.
            if let Some(value) = capturing.as_mut() {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(line.trim());
            }
            continue;
        }
        // A new header line begins. If we were already reading the target, its
        // folded value is now complete — first match wins.
        if capturing.is_some() {
            break;
        }
        match line.split_once(':') {
            Some((field, value)) if field.trim().eq_ignore_ascii_case(name) => {
                capturing = Some(value.trim().to_string());
            }
            _ => {}
        }
    }
    capturing.map(|value| value.trim().to_string())
}

/// Derive the `provider_spam` score from a raw header block (a
/// `BODY.PEEK[HEADER.FIELDS (X-MIGADU-SPAM-SCORE X-SPAM-SCORE)]` section or a
/// full RFC822 message). Prefers `X-Migadu-Spam-Score`, falling back to
/// `X-Spam-Score`; returns `None` when neither carries a finite number.
pub fn provider_spam_from_header_bytes(section: &[u8]) -> Option<f64> {
    let migadu = header_value_from_bytes(section, "X-Migadu-Spam-Score");
    let generic = header_value_from_bytes(section, "X-Spam-Score");
    crate::rules::provider_spam_from_headers(migadu.as_deref(), generic.as_deref())
}

/// Whether `uid` is a member of a validated UID set (`7`, `3:9`, `5:*`,
/// `1,4:6`). `*` is open-ended, so a set using it admits every UID above its
/// other bound: a stray response is then judged, never silently dropped.
fn uid_set_contains(uid_set: &str, uid: u32) -> bool {
    uid_set.split(',').any(|part| {
        let bound = |s: &str| {
            if s == "*" {
                u32::MAX
            } else {
                s.parse().unwrap_or(0)
            }
        };
        match part.split_once(':') {
            Some((a, b)) => {
                let (a, b) = (bound(a), bound(b));
                (a.min(b)..=a.max(b)).contains(&uid) || (part.contains('*') && uid >= a.min(b))
            }
            None => bound(part) == uid,
        }
    })
}

fn validate_uid_set(uid_set: &str) -> Result<(), ImapError> {
    if uid_set.is_empty()
        || !uid_set
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b',' | b'*'))
    {
        return Err(ImapError::Protocol("invalid UID set".to_string()));
    }
    Ok(())
}

/// Find a message UID by its Message-ID header in a given folder.
///
/// Uses IMAP SEARCH HEADER to locate the message.
pub async fn find_uid_by_message_id(
    client: &mut ImapClient,
    folder: &str,
    message_id: &str,
) -> Result<Option<u32>, ImapError> {
    find_uid_by_message_id_in(
        &mut client.session,
        folder,
        message_id,
        client.message_id_search,
    )
    .await
}

/// [`find_uid_by_message_id`] over any transport, so the scripted-server tests
/// can drive it without TLS.
async fn find_uid_by_message_id_in<T>(
    session: &mut Session<T>,
    folder: &str,
    message_id: &str,
    search: MessageIdSearch,
) -> Result<Option<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    // A refused search is an error, never "not there": restore and migrate
    // append a copy, and unsnooze moves the stored UID, on that answer.
    Ok(search
        .candidates(session, message_id)
        .await?
        .first()
        .copied())
}

/// Find the single message whose Message-ID header equals `message_id`
/// exactly, or `None` when identity cannot be established unambiguously.
///
/// [`find_uid_by_message_id`] is best-effort: IMAP `SEARCH HEADER` is a
/// substring match and it returns an arbitrary first hit, so it must never be
/// treated as identity verification for destructive actions. This primitive
/// instead treats the search hits as *candidates*, fetches every candidate's
/// actual Message-ID header (`BODY.PEEK`, no flag changes), normalizes both
/// sides (whitespace, angle brackets), and requires exact equality. It returns
/// `Ok(Some(uid))` only when **exactly one** candidate matches exactly; zero
/// or multiple exact matches (duplicate Message-IDs) return `Ok(None)` so
/// callers with destructive intent skip instead of acting on an ambiguous
/// identity.
pub async fn find_unique_uid_by_exact_message_id(
    client: &mut ImapClient,
    folder: &str,
    message_id: &str,
) -> Result<Option<u32>, ImapError> {
    Ok(
        match find_exact_message_id_match(client, folder, message_id).await? {
            ExactMessageIdMatch::Unique(uid) => Some(uid),
            ExactMessageIdMatch::None | ExactMessageIdMatch::Ambiguous => None,
        },
    )
}

/// Classification of an exact Message-ID lookup, distinguishing "no exact match"
/// from "more than one exact match" so callers can report an explicit, stable
/// ambiguous status instead of collapsing both to `None` and inventing a UID.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ExactMessageIdMatch {
    /// Exactly one candidate's Message-ID matched exactly (its UID).
    Unique(u32),
    /// No candidate matched exactly.
    None,
    /// More than one candidate matched exactly (duplicate Message-IDs) — no
    /// arbitrary UID is returned.
    Ambiguous,
}

/// How the connected server looks a message up by its Message-ID header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageIdSearch {
    /// RFC 3501: `HEADER` matches any part of the value, and every completed
    /// search sends a SEARCH line.
    Standard,
    /// iCloud: `HEADER` matches the whole value only, so the ID is found with
    /// its angle brackets and never without them, and a search that matches
    /// nothing is a tagged OK with no SEARCH line.
    ICloud,
}

impl MessageIdSearch {
    fn for_host(imap_host: &str) -> Self {
        if imap_host.trim().eq_ignore_ascii_case("imap.mail.me.com") {
            Self::ICloud
        } else {
            Self::Standard
        }
    }

    fn query(self, message_id: &str) -> Result<String, ImapError> {
        let header = |value: &str| {
            Ok::<_, ImapError>(format!(
                "HEADER Message-ID {}",
                imap_quoted_string_arg(value)?
            ))
        };
        match (self, normalize_message_id(message_id)) {
            // The bare form still finds a message sent without the brackets.
            (Self::ICloud, Some(bare)) => Ok(format!(
                "OR {} {}",
                header(&format!("<{bare}>"))?,
                header(&bare)?
            )),
            _ => header(message_id),
        }
    }

    /// The UIDs, in the folder open on `session`, whose Message-ID header may
    /// be `message_id`. A search the server refuses or never finishes is an
    /// error, never "no such message".
    async fn candidates<T>(
        self,
        session: &mut Session<T>,
        message_id: &str,
    ) -> Result<Vec<u32>, ImapError>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
    {
        let query = self.query(message_id)?;
        match self {
            Self::Standard => uid_search_checked(session, &query).await,
            Self::ICloud => Ok(uid_search_response(session, &query)
                .await?
                .unwrap_or_default()),
        }
    }
}

/// Resolve a Message-ID to a single UID by exact header match, distinguishing
/// zero / unique / ambiguous outcomes.
///
/// IMAP `SEARCH HEADER` is a substring match returning an arbitrary hit order,
/// so its results are treated only as *candidates*: this fetches every
/// candidate's actual Message-ID header (`BODY.PEEK`, no flag changes), compares
/// exactly after normalization, and returns [`ExactMessageIdMatch::Unique`] only
/// when exactly one candidate matches. Multiple exact matches yield
/// [`ExactMessageIdMatch::Ambiguous`] (never an arbitrary UID). Bounded: it
/// fetches only Message-ID headers of the search hits and never marks anything
/// read.
pub async fn find_exact_message_id_match(
    client: &mut ImapClient,
    folder: &str,
    message_id: &str,
) -> Result<ExactMessageIdMatch, ImapError> {
    let exact_uids = find_uids_by_exact_message_id(client, folder, message_id).await?;
    Ok(match exact_uids.as_slice() {
        [] => ExactMessageIdMatch::None,
        [uid] => ExactMessageIdMatch::Unique(*uid),
        _ => ExactMessageIdMatch::Ambiguous,
    })
}

/// Return every UID whose Message-ID header exactly matches `message_id`.
///
/// This keeps IMAP's substring-based SEARCH result out of destructive code:
/// every candidate header is fetched with BODY.PEEK and compared after strict
/// Message-ID normalization. Replacement cleanup may then remove all verified
/// copies of one logical draft, including duplicates left by an interrupted
/// earlier edit, without touching a merely similar Message-ID.
pub async fn find_uids_by_exact_message_id(
    client: &mut ImapClient,
    folder: &str,
    message_id: &str,
) -> Result<Vec<u32>, ImapError> {
    find_uids_by_exact_message_id_in(
        &mut client.session,
        folder,
        message_id,
        client.message_id_search,
    )
    .await
}

/// [`find_uids_by_exact_message_id`] over any transport, so the
/// scripted-server tests can drive it without TLS.
async fn find_uids_by_exact_message_id_in<T>(
    session: &mut Session<T>,
    folder: &str,
    message_id: &str,
    search: MessageIdSearch,
) -> Result<Vec<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    // A refused search is an error, never "no such message": a draft edit
    // appends its replacement, and a send appends a Sent copy, on that answer.
    let candidate_uids = search.candidates(session, message_id).await?;
    if candidate_uids.is_empty() {
        return Ok(Vec::new());
    }
    let uid_set_arg = candidate_uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let headers = fetch_message_headers_in(session, folder, &uid_set_arg).await?;
    let Some(wanted) = normalize_message_id(message_id) else {
        return Ok(Vec::new());
    };
    let mut exact_uids: Vec<u32> = headers
        .into_iter()
        .filter_map(|header| {
            let candidate = normalize_message_id(header.message_id.as_deref()?)?;
            (candidate == wanted).then_some(header.uid)
        })
        .collect();
    exact_uids.sort_unstable();
    exact_uids.dedup();
    Ok(exact_uids)
}

/// Pure candidate selection for [`find_unique_uid_by_exact_message_id`]:
/// among `(uid, Message-ID header)` candidates produced by a substring-based
/// search, return the UID whose Message-ID equals `wanted` exactly after
/// normalization — and only when exactly one such candidate exists. Zero or
/// multiple exact matches return `None` (fail closed on ambiguity).
pub fn select_unique_exact_message_id(
    candidates: &[(u32, Option<String>)],
    wanted: &str,
) -> Option<u32> {
    match classify_exact_message_id_match(candidates, wanted) {
        ExactMessageIdMatch::Unique(uid) => Some(uid),
        ExactMessageIdMatch::None | ExactMessageIdMatch::Ambiguous => None,
    }
}

/// Pure classification of exact Message-ID candidates: among `(uid, Message-ID
/// header)` candidates from a substring search, distinguish no exact match, a
/// single exact match, and multiple exact matches (duplicate Message-IDs) after
/// normalization. Backs [`find_exact_message_id_match`].
pub fn classify_exact_message_id_match(
    candidates: &[(u32, Option<String>)],
    wanted: &str,
) -> ExactMessageIdMatch {
    let Some(wanted) = normalize_message_id(wanted) else {
        return ExactMessageIdMatch::None;
    };
    let mut exact = candidates.iter().filter_map(|(uid, header)| {
        let candidate = normalize_message_id(header.as_deref()?)?;
        (candidate == wanted).then_some(*uid)
    });
    let Some(unique) = exact.next() else {
        return ExactMessageIdMatch::None;
    };
    if exact.next().is_some() {
        ExactMessageIdMatch::Ambiguous
    } else {
        ExactMessageIdMatch::Unique(unique)
    }
}

/// Normalize a Message-ID for exact comparison: trim surrounding whitespace
/// and strip the angle brackets. Returns `None` when nothing remains. No
/// case folding — a case mismatch stays a mismatch (fail closed).
pub fn normalize_message_id(raw: &str) -> Option<String> {
    let bare = raw.trim().trim_matches(['<', '>']).trim();
    if bare.is_empty() {
        None
    } else {
        Some(bare.to_string())
    }
}

/// Search the currently selected/examined mailbox for evidence collection.
///
/// Callers must open the mailbox with `examine_folder_for_evidence` first.
pub async fn evidence_search_selected_uids(
    client: &mut ImapClient,
    query: &str,
) -> Result<Vec<u32>, ImapError> {
    evidence_search_selected_uids_in(&mut client.session, query).await
}

/// [`evidence_search_selected_uids`] over any transport, so the
/// scripted-server tests can drive it without TLS.
async fn evidence_search_selected_uids_in<T>(
    session: &mut Session<T>,
    query: &str,
) -> Result<Vec<u32>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(query)?;
    uid_search_checked(session, query).await
}

/// Search the currently selected/examined mailbox by one of the RFC5322
/// threading headers used for evidence expansion.
pub async fn evidence_search_selected_header_uids(
    client: &mut ImapClient,
    header_name: &str,
    value: &str,
) -> Result<Vec<u32>, ImapError> {
    let query = evidence_header_search_query(header_name, value)?;
    evidence_search_selected_uids(client, &query).await
}

pub fn evidence_header_search_query(header_name: &str, value: &str) -> Result<String, ImapError> {
    match header_name {
        "Message-ID" | "In-Reply-To" | "References" => Ok(format!(
            "HEADER {header_name} {}",
            imap_quoted_string_arg(value)?
        )),
        _ => Err(ImapError::Protocol(format!(
            "unsupported evidence thread header {header_name:?}"
        ))),
    }
}

fn imap_quoted_string_arg(value: &str) -> Result<String, ImapError> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(ImapError::Protocol(
            "invalid characters in quoted IMAP string".to_string(),
        ));
    }

    Ok(format!(
        "\"{}\"",
        value.replace('\\', r"\\").replace('"', "\\\"")
    ))
}

/// Fetch List-Unsubscribe and List-Unsubscribe-Post headers for a message.
///
/// Returns `(list_unsubscribe, list_unsubscribe_post)` as unfolded raw field
/// text — each is None if that header is absent. A UID the server does not
/// return is [`ImapError::NotFound`].
pub async fn fetch_list_unsubscribe_headers(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<(Option<String>, Option<String>), ImapError> {
    fetch_list_unsubscribe_headers_in(&mut client.session, folder, uid).await
}

/// [`fetch_list_unsubscribe_headers`] over any transport, so the
/// scripted-server tests can drive it without TLS.
async fn fetch_list_unsubscribe_headers_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
) -> Result<(Option<String>, Option<String>), ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let uid_range = format!("{uid}");
    // Read through the tagged completion before using the reply; see
    // drafts_special_use_folder_in.
    let fetches: Vec<async_imap::types::Fetch> = session
        .uid_fetch(&uid_range, "BODY.PEEK[HEADER]")
        .await
        .map_err(|e| ImapError::Protocol(format!("UID FETCH {uid} HEADER: {e}")))?
        .try_collect()
        .await
        .map_err(|e| ImapError::Protocol(format!("UID FETCH parse error: {e}")))?;

    let Some(fetch) = fetches.first() else {
        return Err(ImapError::NotFound(uid));
    };
    // A `BODY[HEADER]` reply lands in `header()`; `body()` only holds `BODY[]`.
    let header_bytes = fetch.header().ok_or_else(|| {
        ImapError::Protocol(format!(
            "UID FETCH {uid} HEADER: reply has no header section"
        ))
    })?;
    // `parse_headers` returns None only when the section holds no fields.
    let Some(parsed) = mail_parser::MessageParser::default().parse_headers(header_bytes) else {
        return Ok((None, None));
    };

    // Take the raw field text: mail-parser parses List-Unsubscribe as an
    // address list, so its parsed value is not the `<URI>, <URI>` text
    // (RFC 2369) that `unsubscribe::parse_list_unsubscribe` reads.
    let raw_field = |name: &str| {
        parsed
            .headers()
            .iter()
            .find(|h| h.name.as_str().eq_ignore_ascii_case(name))
            .map(|h| {
                let raw = String::from_utf8_lossy(&header_bytes[h.offset_start..h.offset_end]);
                // Unfold (RFC 5322 §2.2.3): drop the line breaks, keep the
                // whitespace that followed them.
                raw.replace(['\r', '\n'], "").trim().to_string()
            })
    };

    Ok((
        raw_field("List-Unsubscribe"),
        raw_field("List-Unsubscribe-Post"),
    ))
}

/// Map human-readable flag names to IMAP flag format.
pub fn map_flag_name(flag: &str) -> String {
    match flag.to_lowercase().as_str() {
        "seen" => "\\Seen".to_string(),
        "flagged" => "\\Flagged".to_string(),
        "answered" => "\\Answered".to_string(),
        "draft" => "\\Draft".to_string(),
        "deleted" => "\\Deleted".to_string(),
        _ if flag.starts_with('\\') => flag.to_string(),
        _ => flag.to_string(),
    }
}

/// A flag name in the local index spelling: async-imap's `Debug` of the
/// parsed flag (`"Seen"`, `"Flagged"`, `Custom("$Label")`), which is how every
/// FETCH summary stores flags.
pub fn index_flag_name(flag: &str) -> String {
    format!("{:?}", async_imap::types::Flag::from(map_flag_name(flag)))
}

/// Patch the local message index after Envelope itself added or removed
/// `flag` on the server, so the change never reads as another client's read.
/// Call only after the server STORE succeeded.
pub fn record_own_flag_change(
    db: &envelope_email_store::Database,
    account_id: &str,
    folder: &str,
    uids: &[u32],
    flag: &str,
    add: bool,
) -> Result<usize, envelope_email_store::StoreError> {
    db.patch_indexed_message_flags(account_id, folder, uids, &index_flag_name(flag), add)
}

/// Search messages in a folder using IMAP SEARCH.
pub async fn search(
    client: &mut ImapClient,
    folder: &str,
    query: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError> {
    search_in(&mut client.session, folder, query, limit).await
}

/// [`search`] over any transport, so the scripted-server tests can drive it
/// without TLS.
async fn search_in<T>(
    session: &mut Session<T>,
    folder: &str,
    query: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;
    validate_imap_input(query)?;

    // Map bare free-text terms to a TEXT search so they behave like the
    // field-qualified queries agents expect (issue #63).
    let search_criteria = normalize_search_query(query);

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let mut uids = uid_search_checked(session, &search_criteria).await?;

    // Newest first
    uids.reverse();
    uids.truncate(limit as usize);

    if uids.is_empty() {
        return Ok(Vec::new());
    }

    let uid_range = uids
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",");

    // A refused FETCH is an error, never "no matches": snooze escalates a
    // follow-up whose search finds no reply. Search does not fetch the
    // spam-score headers, so `provider_spam` stays absent.
    Ok(uid_fetch_checked(
        session,
        folder,
        &uid_range,
        "(UID FLAGS ENVELOPE RFC822.SIZE)",
    )
    .await?
    .into_iter()
    .filter_map(|fetch| fetch.summary)
    .collect())
}

/// Move a message from one folder to another by UID (copy + delete).
pub async fn move_message(
    client: &mut ImapClient,
    uid: u32,
    from: &str,
    to: &str,
) -> Result<(), ImapError> {
    validate_imap_input(from)?;
    validate_imap_input(to)?;

    client
        .session
        .select(from)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {from}: {e}")))?;

    let uid_str = uid.to_string();

    let quoted_to = imap_mailbox_arg(to);

    client
        .session
        .uid_copy(&uid_str, &quoted_to)
        .await
        .map_err(|e| ImapError::Protocol(format!("UID COPY {uid} to {to}: {e}")))?;

    {
        let store_stream = client
            .session
            .uid_store(&uid_str, "+FLAGS (\\Deleted)")
            .await
            .map_err(|e| ImapError::Protocol(format!("UID STORE +FLAGS \\Deleted {uid}: {e}")))?;

        finish_command(store_stream, &format!("UID STORE +FLAGS \\Deleted {uid}")).await?;
    }

    // Scope the expunge to exactly this UID so we never remove another
    // session's \Deleted messages (see expunge_uids).
    expunge_uids(client, &uid_str).await?;

    debug!("moved UID {uid} from {from} to {to}");
    Ok(())
}

/// Copy a message from one folder to another by UID.
pub async fn copy_message(
    client: &mut ImapClient,
    uid: u32,
    from: &str,
    to: &str,
) -> Result<(), ImapError> {
    validate_imap_input(from)?;
    validate_imap_input(to)?;

    client
        .session
        .select(from)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {from}: {e}")))?;

    let uid_str = uid.to_string();
    let quoted_to = imap_mailbox_arg(to);

    client
        .session
        .uid_copy(&uid_str, &quoted_to)
        .await
        .map_err(|e| ImapError::Protocol(format!("UID COPY {uid} to {to}: {e}")))?;

    debug!("copied UID {uid} from {from} to {to}");
    Ok(())
}

/// Delete a message by UID (mark \Deleted + expunge).
pub async fn delete_message(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<(), ImapError> {
    validate_imap_input(folder)?;

    client
        .session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let uid_str = uid.to_string();

    {
        let store_stream = client
            .session
            .uid_store(&uid_str, "+FLAGS (\\Deleted)")
            .await
            .map_err(|e| ImapError::Protocol(format!("UID STORE +FLAGS \\Deleted {uid}: {e}")))?;

        finish_command(store_stream, &format!("UID STORE +FLAGS \\Deleted {uid}")).await?;
    }

    // Scope the expunge to exactly this UID so we never remove another
    // session's \Deleted messages (see expunge_uids).
    expunge_uids(client, &uid_str).await?;

    debug!("deleted UID {uid} from {folder}");
    Ok(())
}

/// What the server holds at one `(folder, UID)` right now, read before a
/// single-message mutation so the caller can refuse to act on a stale handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidProbe {
    /// UIDVALIDITY of `folder` as reported by SELECT.
    pub uid_validity: Option<u32>,
    /// Current flags (index spelling, e.g. `"Seen"`); `None` when the UID is
    /// not in the mailbox (moved, expunged, or never existed).
    pub flags: Option<Vec<String>>,
    /// Message-ID of the message at that UID, brackets stripped.
    pub message_id: Option<String>,
}

impl UidProbe {
    pub fn exists(&self) -> bool {
        self.flags.is_some()
    }
}

/// SELECT `folder` and read the FLAGS and Message-ID of exactly `uid`.
///
/// `UID STORE`/`UID COPY` against a UID that is no longer in the mailbox are
/// silent no-ops on most servers, so a mutation that skips this probe reports
/// success for a change that never happened. The header read is
/// `BODY.PEEK`, so probing never sets `\Seen`.
pub async fn probe_uid(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
) -> Result<UidProbe, ImapError> {
    probe_uid_in(&mut client.session, folder, uid).await
}

/// [`probe_uid`] over any transport, so the scripted-server tests can drive it
/// without TLS.
async fn probe_uid_in<T>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
) -> Result<UidProbe, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let selected = select_folder_info_in(session, folder).await?;
    // A refused FETCH is an error, never a UID that is gone: a draft discard
    // drops its local draft when the probe says the mailbox copy is gone.
    let fetched = uid_fetch_checked(
        session,
        folder,
        &uid.to_string(),
        "(UID FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
    )
    .await?;
    let found = fetched.into_iter().find(|fetch| fetch.uid == Some(uid));
    Ok(UidProbe {
        uid_validity: selected.uid_validity,
        message_id: found
            .as_ref()
            .and_then(|fetch| fetch.header.as_deref())
            .and_then(parse_message_id_from_header_section),
        flags: found.map(|fetch| fetch.flags),
    })
}

/// Find the one message in `folder` with UID ≥ `first_uid` whose Message-ID
/// equals `message_id` exactly, by FETCHing headers rather than SEARCHing.
///
/// Some servers (Migadu, measured) answer `SEARCH HEADER` from an index that
/// lags a just-completed COPY by seconds, so a message moved a moment ago is
/// "not found". FETCH reads the mailbox itself. `first_uid` bounds the scan:
/// pass the destination's UIDNEXT captured before a move to read only what
/// the move added, or 1 to scan a small folder (Snoozed) whole. Zero or several
/// exact matches return `None`.
pub async fn find_unique_uid_by_message_id_from(
    client: &mut ImapClient,
    folder: &str,
    message_id: &str,
    first_uid: u32,
) -> Result<Option<u32>, ImapError> {
    let selected = select_folder_info(client, folder).await?;
    if selected.exists == 0 {
        return Ok(None);
    }
    let range = format!("{}:*", first_uid.max(1));
    let headers = fetch_message_headers_selected_uid_set(client, folder, &range).await?;
    Ok(unique_uid_from(&headers, message_id, first_uid))
}

/// Pure part of [`find_unique_uid_by_message_id_from`]. `n:*` returns the
/// highest message even when `n` is past it, so UIDs below `first_uid` are
/// dropped before the exact Message-ID comparison.
pub fn unique_uid_from(headers: &[MessageHeader], message_id: &str, first_uid: u32) -> Option<u32> {
    let candidates: Vec<(u32, Option<String>)> = headers
        .iter()
        .filter(|h| h.uid >= first_uid)
        .map(|h| (h.uid, h.message_id.clone()))
        .collect();
    select_unique_exact_message_id(&candidates, message_id)
}

/// Set a flag on a message by UID.
pub async fn set_flag(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
    flag: &str,
) -> Result<(), ImapError> {
    validate_imap_input(folder)?;

    client
        .session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let imap_flag = map_flag_name(flag);
    validate_imap_input(&imap_flag)?;
    let store_query = format!("+FLAGS ({imap_flag})");

    let store_stream = client
        .session
        .uid_store(&uid.to_string(), &store_query)
        .await
        .map_err(|e| ImapError::Protocol(format!("UID STORE {store_query} {uid}: {e}")))?;

    finish_command(store_stream, &format!("UID STORE {store_query} {uid}")).await?;

    debug!("set flag {imap_flag} on UID {uid} in {folder}");
    Ok(())
}

/// Create a new mailbox (folder) on the IMAP server.
///
/// Idempotent: if the mailbox already exists, the server returns an error
/// which is logged and converted into success (the caller doesn't care
/// whether the folder was created just now or previously). Used by
/// `snooze` to ensure the `Snoozed` folder exists before moving messages.
pub async fn create_folder(client: &mut ImapClient, folder: &str) -> Result<(), ImapError> {
    validate_imap_input(folder)?;
    match client.session.create(folder).await {
        Ok(()) => {
            debug!("created folder: {folder}");
            Ok(())
        }
        Err(e) => {
            // Already exists is fine — log and continue.
            let msg = e.to_string();
            if msg.contains("already exists") || msg.contains("ALREADYEXISTS") {
                debug!("folder {folder} already exists");
                Ok(())
            } else {
                Err(ImapError::Protocol(format!("CREATE {folder}: {e}")))
            }
        }
    }
}

/// Mark a message as seen (read) by setting the `\Seen` flag.
///
/// Since [`fetch_message`] uses `BODY.PEEK[]` to avoid auto-marking messages
/// as read, callers must invoke this explicitly when the user indicates they
/// want the message flagged as seen (e.g., dashboard "Mark as read" button).
pub async fn mark_seen(client: &mut ImapClient, folder: &str, uid: u32) -> Result<(), ImapError> {
    set_flag(client, folder, uid, "seen").await
}

/// Remove a flag from a message by UID.
pub async fn remove_flag(
    client: &mut ImapClient,
    folder: &str,
    uid: u32,
    flag: &str,
) -> Result<(), ImapError> {
    validate_imap_input(folder)?;

    client
        .session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let imap_flag = map_flag_name(flag);
    validate_imap_input(&imap_flag)?;
    let store_query = format!("-FLAGS ({imap_flag})");

    let store_stream = client
        .session
        .uid_store(&uid.to_string(), &store_query)
        .await
        .map_err(|e| ImapError::Protocol(format!("UID STORE {store_query} {uid}: {e}")))?;

    finish_command(store_stream, &format!("UID STORE {store_query} {uid}")).await?;

    debug!("removed flag {imap_flag} from UID {uid} in {folder}");
    Ok(())
}

/// One attachment fetched for download, with the identity of the message it
/// came from (the threat gate checks that message's tags and verdicts).
#[derive(Debug, Clone)]
pub struct DownloadedAttachment {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    /// [`crate::threat::sole_message_id`] of the containing message: the
    /// identity the threat engine stored its verdict under.
    pub message_id: Option<String>,
    /// Content fingerprint of the containing message. `None` for an
    /// attachment fetched part by part from an over-cap message: there are
    /// no complete bytes to fingerprint.
    pub content_fingerprint: Option<String>,
}

/// Fetch a specific attachment by filename from a message.
pub async fn download_attachment(
    client: &mut ImapClient,
    uid: u32,
    filename: &str,
    folder: &str,
) -> Result<DownloadedAttachment, ImapError> {
    download_attachment_in(&mut client.session, uid, filename, folder).await
}

/// [`download_attachment`] over any transport, so the scripted-server tests
/// can drive it without TLS.
async fn download_attachment_in<T>(
    session: &mut Session<T>,
    uid: u32,
    filename: &str,
    folder: &str,
) -> Result<DownloadedAttachment, ImapError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    validate_imap_input(folder)?;

    session
        .select(folder)
        .await
        .map_err(|e| ImapError::Protocol(format!("SELECT {folder}: {e}")))?;

    let uid_range = format!("{uid}");
    let expected_sizes = declared_raw_message_sizes_in(session, folder, &uid_range).await?;
    if oversize_declared(&expected_sizes, uid).is_some() {
        return download_attachment_part_in(session, uid, filename, folder).await;
    }
    for size in &expected_sizes {
        refuse_oversize_message(size)?;
    }
    // Read through the tagged completion before using the reply; see
    // drafts_special_use_folder_in.
    let fetches: Vec<async_imap::types::Fetch> = session
        .uid_fetch(&uid_range, "(UID BODY.PEEK[])")
        .await
        .map_err(|e| ImapError::Protocol(format!("UID FETCH {uid}: {e}")))?
        .try_collect()
        .await
        .map_err(|e| ImapError::Protocol(format!("UID FETCH parse error: {e}")))?;

    // Unsolicited FETCH updates for other messages share the reply; keep ours.
    let Some(fetch) = fetches.iter().find(|f| f.uid == Some(uid)) else {
        return Err(ImapError::NotFound(uid));
    };
    let fetched_uid = uid;
    let expected_size = expected_raw_message_size(&expected_sizes, fetched_uid)?;
    let body = fetch
        .body()
        .ok_or_else(|| missing_body_protocol_error(folder, &uid_range, Some(fetched_uid)))?;
    validate_raw_message_body_size(fetched_uid, expected_size, body)?;
    let parsed = mail_parser::MessageParser::default()
        .parse(body)
        .ok_or_else(|| ImapError::Protocol(format!("failed to parse message UID {uid}")))?;

    let message_id = crate::threat::sole_message_id(body);
    let fingerprint = crate::threat::content_fingerprint(body);
    for attachment in parsed.attachments() {
        if attachment.attachment_name().unwrap_or("unnamed") == filename {
            return downloaded_attachment(uid, attachment, message_id, fingerprint);
        }
    }
    Err(ImapError::Protocol(format!(
        "attachment '{filename}' not found in UID {uid}"
    )))
}

/// Copy one parsed attachment's decoded bytes out, refusing an oversize one.
/// Both download paths end here, so the bytes written are the same.
fn downloaded_attachment(
    uid: u32,
    attachment: &mail_parser::MessagePart<'_>,
    message_id: Option<String>,
    content_fingerprint: Option<String>,
) -> Result<DownloadedAttachment, ImapError> {
    let att_name = attachment
        .attachment_name()
        .unwrap_or("unnamed")
        .to_string();
    ingress::validate_attachment_size(attachment.len()).map_err(|reason| {
        ImapError::Protocol(format!(
            "attachment fetch refused for UID {uid}: decoded attachment {:?}: {reason}",
            att_name
        ))
    })?;
    let content_type = attachment
        .content_type()
        .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
        .unwrap_or_else(|| "application/octet-stream".to_string());
    Ok(DownloadedAttachment {
        filename: att_name,
        content_type: ingress::normalize_content_type(&content_type),
        bytes: attachment.contents().to_vec(),
        message_id,
        content_fingerprint,
    })
}

/// Extract first email address from a mail-parser Address.
/// Extract every address from a mail-parser address header as a list.
///
/// Unlike [`mp_first_address`], this preserves the full recipient set so
/// agent-facing output can expose all `To`/`Cc` recipients rather than only
/// the first one.
fn mp_all_addresses(header: Option<&mail_parser::Address<'_>>) -> Vec<String> {
    let mut out = Vec::new();
    match header {
        Some(mail_parser::Address::List(list)) => {
            for a in list.iter() {
                if let Some(addr) = a.address.as_ref() {
                    out.push(addr.to_string());
                }
            }
        }
        Some(mail_parser::Address::Group(groups)) => {
            for g in groups.iter() {
                for a in g.addresses.iter() {
                    if let Some(addr) = a.address.as_ref() {
                        out.push(addr.to_string());
                    }
                }
            }
        }
        None => {}
    }
    out
}

fn mp_first_address(header: Option<&mail_parser::Address<'_>>) -> String {
    match header {
        Some(addr) => match addr {
            mail_parser::Address::List(list) => list
                .first()
                .and_then(|a| a.address.as_ref())
                .map(|a| a.to_string())
                .unwrap_or_default(),
            mail_parser::Address::Group(groups) => groups
                .first()
                .and_then(|g| g.addresses.first())
                .and_then(|a| a.address.as_ref())
                .map(|a| a.to_string())
                .unwrap_or_default(),
        },
        None => String::new(),
    }
}

/// Format IMAP envelope addresses into a comma-separated string.
fn imap_envelope_addresses(addrs: &Option<Vec<imap_proto::types::Address<'_>>>) -> String {
    match addrs {
        Some(list) => list
            .iter()
            .map(|a| {
                let mailbox = a
                    .mailbox
                    .as_ref()
                    .map(|m| String::from_utf8_lossy(m).to_string())
                    .unwrap_or_default();
                let host = a
                    .host
                    .as_ref()
                    .map(|h| String::from_utf8_lossy(h).to_string())
                    .unwrap_or_default();
                if host.is_empty() {
                    mailbox
                } else {
                    format!("{mailbox}@{host}")
                }
            })
            .collect::<Vec<_>>()
            .join(", "),
        None => String::new(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_imap_mailbox_arg_quotes_workmail_junk_folder() {
        assert_eq!(imap_mailbox_arg("Junk E-mail"), "\"Junk E-mail\"");
    }

    // ── select_unique_exact_message_id (identity verification) ──────────
    // IMAP `SEARCH HEADER` is substring-based, so its hits are only
    // candidates; destructive callers need exact, unique verification.

    #[test]
    fn exact_message_id_match_excludes_substring_collisions() {
        // Both candidates contain the wanted id as a substring (both would be
        // SEARCH hits); only UID 7 is an exact match.
        let candidates = vec![
            (7, Some("<queued-1@martin.fm>".to_string())),
            (9, Some("<zzz-queued-1@martin.fm.evil.example>".to_string())),
            (11, Some("<queued-1@martin.fm.suffix>".to_string())),
        ];
        assert_eq!(
            select_unique_exact_message_id(&candidates, "queued-1@martin.fm"),
            Some(7)
        );
    }

    #[test]
    fn ambiguous_exact_matches_return_none() {
        // Duplicate Message-IDs (e.g. an appended copy): identity is
        // ambiguous, so no UID may be returned for destructive use.
        let candidates = vec![
            (7, Some("<dup@martin.fm>".to_string())),
            (9, Some("<dup@martin.fm>".to_string())),
        ];
        assert_eq!(
            select_unique_exact_message_id(&candidates, "dup@martin.fm"),
            None
        );
    }

    #[test]
    fn classify_exact_message_id_match_distinguishes_none_unique_ambiguous() {
        // Unique: exactly one exact match among substring collisions.
        let unique = vec![
            (7, Some("<queued-1@martin.fm>".to_string())),
            (11, Some("<queued-1@martin.fm.suffix>".to_string())),
        ];
        assert_eq!(
            classify_exact_message_id_match(&unique, "queued-1@martin.fm"),
            ExactMessageIdMatch::Unique(7)
        );

        // None: only substring collisions, no exact match — distinct from ambiguity.
        let none = vec![
            (9, Some("<zzz-queued-1@martin.fm.evil>".to_string())),
            (13, None),
        ];
        assert_eq!(
            classify_exact_message_id_match(&none, "queued-1@martin.fm"),
            ExactMessageIdMatch::None
        );
        assert_eq!(
            classify_exact_message_id_match(&[], "queued-1@martin.fm"),
            ExactMessageIdMatch::None
        );

        // Ambiguous: duplicate exact Message-IDs — an explicit, stable status
        // that never collapses to None or fabricates a UID.
        let ambiguous = vec![
            (7, Some("<dup@martin.fm>".to_string())),
            (9, Some(" <DUP-not-equal@martin.fm> ".to_string())),
            (12, Some("<dup@martin.fm>".to_string())),
        ];
        assert_eq!(
            classify_exact_message_id_match(&ambiguous, "dup@martin.fm"),
            ExactMessageIdMatch::Ambiguous
        );

        // Empty / bracket-only wanted normalizes away → None.
        assert_eq!(
            classify_exact_message_id_match(&unique, "   "),
            ExactMessageIdMatch::None
        );
    }

    #[test]
    fn zero_exact_matches_return_none() {
        let candidates = vec![(7, Some("<other@martin.fm>".to_string())), (9, None)];
        assert_eq!(
            select_unique_exact_message_id(&candidates, "queued-1@martin.fm"),
            None
        );
        assert_eq!(
            select_unique_exact_message_id(&[], "queued-1@martin.fm"),
            None
        );
    }

    #[test]
    fn exact_match_normalizes_brackets_and_whitespace_on_both_sides() {
        let candidates = vec![(7, Some("  <a@b.example>  ".to_string()))];
        assert_eq!(
            select_unique_exact_message_id(&candidates, "a@b.example"),
            Some(7)
        );
        assert_eq!(
            select_unique_exact_message_id(&candidates, "<a@b.example>"),
            Some(7)
        );
        // Case differences are NOT folded away — fail closed.
        assert_eq!(
            select_unique_exact_message_id(&candidates, "A@B.EXAMPLE"),
            None
        );
    }

    #[test]
    fn empty_or_bracket_only_wanted_id_matches_nothing() {
        let candidates = vec![(7, Some("<a@b.example>".to_string()))];
        assert_eq!(select_unique_exact_message_id(&candidates, ""), None);
        assert_eq!(select_unique_exact_message_id(&candidates, "<>"), None);
        assert_eq!(select_unique_exact_message_id(&candidates, "   "), None);
    }

    // ── parse_message_id_from_header_section (FETCH section boundary) ───
    // Representative `BODY[HEADER.FIELDS (MESSAGE-ID)]` section payloads:
    // header lines, CRLF-terminated, ending with an empty line.

    #[test]
    fn header_section_parses_message_id_from_representative_fetch_data() {
        let section = b"Message-ID: <queued-1@martin.fm>\r\n\r\n";
        assert_eq!(
            parse_message_id_from_header_section(section).as_deref(),
            Some("queued-1@martin.fm")
        );
        // Case-insensitive header name, as servers commonly emit it.
        let lower = b"Message-Id: <queued-2@martin.fm>\r\n\r\n";
        assert_eq!(
            parse_message_id_from_header_section(lower).as_deref(),
            Some("queued-2@martin.fm")
        );
    }

    #[test]
    fn header_section_parses_folded_message_id_header() {
        // RFC 5322 folding: continuation line starts with whitespace.
        let folded = b"Message-ID:\r\n <folded-3@martin.fm>\r\n\r\n";
        assert_eq!(
            parse_message_id_from_header_section(folded).as_deref(),
            Some("folded-3@martin.fm")
        );
    }

    #[test]
    fn header_section_without_message_id_yields_none() {
        assert_eq!(
            parse_message_id_from_header_section(b"Subject: hi\r\n\r\n"),
            None
        );
        assert_eq!(parse_message_id_from_header_section(b"\r\n"), None);
        assert_eq!(parse_message_id_from_header_section(b""), None);
    }

    #[test]
    fn test_imap_mailbox_arg_escapes_quoted_string_metacharacters() {
        assert_eq!(imap_mailbox_arg(r#"Foo\"Bar"#), r#""Foo\\\"Bar""#);
    }

    #[test]
    fn expunge_strategy_uses_uid_expunge_when_uidplus_present() {
        assert_eq!(
            choose_expunge_strategy(true, "1:5,9"),
            ExpungeStrategy::UidScoped("UID EXPUNGE 1:5,9".to_string())
        );
    }

    #[test]
    fn expunge_strategy_falls_back_to_bare_when_uidplus_absent() {
        assert_eq!(
            choose_expunge_strategy(false, "1:5,9"),
            ExpungeStrategy::BareAll
        );
    }

    #[test]
    fn test_mp_all_addresses_returns_full_recipient_list() {
        let raw = b"From: sender@example.com\r\n\
To: alice@example.com, Bob <bob@example.com>, carol@example.com\r\n\
Cc: dave@example.com, eve@example.com\r\n\
Subject: hi\r\n\r\nbody\r\n";
        let parsed = mail_parser::MessageParser::default()
            .parse(&raw[..])
            .expect("parse");
        assert_eq!(
            mp_all_addresses(parsed.to()),
            vec![
                "alice@example.com".to_string(),
                "bob@example.com".to_string(),
                "carol@example.com".to_string(),
            ]
        );
        assert_eq!(
            mp_all_addresses(parsed.cc()),
            vec![
                "dave@example.com".to_string(),
                "eve@example.com".to_string()
            ]
        );
        // mp_first_address only returns the first — the bug the list fixes.
        assert_eq!(mp_first_address(parsed.to()), "alice@example.com");
    }

    #[test]
    fn test_normalize_search_wraps_bare_term_as_text() {
        assert_eq!(normalize_search_query("Hillan"), r#"TEXT "Hillan""#);
        assert_eq!(
            normalize_search_query("SL unipersonal"),
            r#"TEXT "SL unipersonal""#
        );
        assert_eq!(
            normalize_search_query("régimen matrimonial"),
            r#"TEXT "régimen matrimonial""#
        );
    }

    #[test]
    fn test_normalize_search_passes_through_field_qualified() {
        assert_eq!(
            normalize_search_query("FROM bob@example.com"),
            "FROM bob@example.com"
        );
        assert_eq!(normalize_search_query("TEXT Hillan"), "TEXT Hillan");
        assert_eq!(normalize_search_query("SUBJECT SL"), "SUBJECT SL");
        // Case-insensitive key detection.
        assert_eq!(
            normalize_search_query("from bob@example.com"),
            "from bob@example.com"
        );
        // Grouped queries pass through.
        assert_eq!(
            normalize_search_query("(OR FROM a SUBJECT b)"),
            "(OR FROM a SUBJECT b)"
        );
    }

    #[test]
    fn test_normalize_search_escapes_quotes_in_bare_term() {
        assert_eq!(
            normalize_search_query(r#"say "hi""#),
            r#"TEXT "say \"hi\"""#
        );
    }

    #[test]
    fn test_message_id_search_query_quotes_plain_message_id() {
        assert_eq!(
            MessageIdSearch::Standard
                .query("<abc@example.com>")
                .unwrap(),
            r#"HEADER Message-ID "<abc@example.com>""#
        );
    }

    #[test]
    fn test_message_id_search_query_escapes_untrusted_syntax() {
        assert_eq!(
            MessageIdSearch::Standard
                .query(r#"<a" OR ALL \ "b@example.com>"#)
                .unwrap(),
            r#"HEADER Message-ID "<a\" OR ALL \\ \"b@example.com>""#
        );
        assert_eq!(
            MessageIdSearch::ICloud
                .query(r#"<a" OR ALL \ "b@example.com>"#)
                .unwrap(),
            r#"OR HEADER Message-ID "<a\" OR ALL \\ \"b@example.com>" HEADER Message-ID "a\" OR ALL \\ \"b@example.com""#
        );
    }

    #[test]
    fn test_message_id_search_query_rejects_crlf() {
        for search in [MessageIdSearch::Standard, MessageIdSearch::ICloud] {
            assert!(search.query("<a@example.com>\r\nALL").is_err());
        }
    }

    #[test]
    fn test_missing_body_protocol_error_includes_uid_and_folder() {
        let err = missing_body_protocol_error("Junk E-mail", "1:25", Some(42));
        let ImapError::Protocol(msg) = err else {
            panic!("expected Protocol variant");
        };
        assert!(
            msg.contains("Junk E-mail"),
            "expected folder in message: {msg}"
        );
        assert!(msg.contains("1:25"), "expected uid set in message: {msg}");
        assert!(msg.contains("UID 42"), "expected UID in message: {msg}");
        assert!(
            msg.contains("BODY.PEEK"),
            "expected reason in message: {msg}"
        );
    }

    #[test]
    fn test_missing_body_protocol_error_handles_unknown_uid() {
        let err = missing_body_protocol_error("INBOX", "1:25", None);
        let ImapError::Protocol(msg) = err else {
            panic!("expected Protocol variant");
        };
        assert!(
            msg.contains("unknown UID"),
            "expected unknown-uid placeholder: {msg}"
        );
    }

    #[test]
    fn raw_body_size_must_match_the_preflight_exactly() {
        assert!(validate_raw_message_body_size(42, 3, b"abc").is_ok());
        let err = validate_raw_message_body_size(42, 4, b"abc").unwrap_err();
        assert!(err.to_string().contains("size mismatch"));
        let err = expected_raw_message_size(&[RawMessageSize { uid: 1, size: 3 }], 42).unwrap_err();
        assert!(
            err.to_string()
                .contains("absent from RFC822.SIZE preflight")
        );
    }

    #[test]
    fn test_validate_uid_set_accepts_generated_sequence_sets_only() {
        assert!(validate_uid_set("1:25,30,*").is_ok());
        assert!(validate_uid_set("1 UID SEARCH ALL").is_err());
        assert!(validate_uid_set("").is_err());
    }

    /// Regression guard: reading a message must NEVER auto-set the \Seen flag.
    ///
    /// The dashboard "read message" action calls `fetch_message` for every
    /// message the user opens. If this descriptor were silently changed from
    /// `BODY.PEEK[]` to `BODY[]`, every message the user clicked would be
    /// marked as read on the server — surprising and destructive behavior.
    ///
    /// If this test fails, you are either (a) fixing something legitimate
    /// (in which case update the test) or (b) about to ship a regression.
    #[test]
    fn test_fetch_uses_body_peek() {
        assert_eq!(
            FETCH_MESSAGE_DESCRIPTOR, "(UID FLAGS BODY.PEEK[])",
            "fetch_message must use BODY.PEEK[] to avoid auto-setting \\Seen"
        );
        assert!(
            FETCH_MESSAGE_DESCRIPTOR.contains("BODY.PEEK"),
            "fetch descriptor must contain BODY.PEEK"
        );
        assert!(
            !FETCH_MESSAGE_DESCRIPTOR.contains("BODY[")
                || FETCH_MESSAGE_DESCRIPTOR.contains("BODY.PEEK["),
            "fetch descriptor must not contain BODY[ without .PEEK"
        );
    }

    #[test]
    fn quickstart_peek_descriptor_uses_body_peek_headers_only() {
        assert_eq!(
            QUICKSTART_PEEK_FETCH_DESCRIPTOR,
            "(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])"
        );
        assert!(QUICKSTART_PEEK_FETCH_DESCRIPTOR.contains("BODY.PEEK["));
        assert!(!QUICKSTART_PEEK_FETCH_DESCRIPTOR.contains("BODY[]"));
        assert!(!QUICKSTART_PEEK_FETCH_DESCRIPTOR.contains("BODY["));
    }

    #[test]
    fn summary_fetch_descriptor_is_header_only_and_read_only() {
        assert_eq!(
            FETCH_SUMMARY_DESCRIPTOR,
            "(UID FLAGS ENVELOPE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (X-MIGADU-SPAM-SCORE X-SPAM-SCORE)])"
        );
        // Header fields only, fetched via PEEK — never a full/partial body, so
        // the summary FETCH stays read-only (no `\Seen`) and body-free.
        assert!(FETCH_SUMMARY_DESCRIPTOR.contains("BODY.PEEK[HEADER.FIELDS ("));
        assert!(!FETCH_SUMMARY_DESCRIPTOR.contains("BODY[]"));
        assert!(!FETCH_SUMMARY_DESCRIPTOR.contains("BODY.PEEK[]"));
        assert!(FETCH_SUMMARY_DESCRIPTOR.contains("X-MIGADU-SPAM-SCORE"));
        assert!(FETCH_SUMMARY_DESCRIPTOR.contains("X-SPAM-SCORE"));
    }

    #[test]
    fn provider_spam_from_migadu_header_section() {
        let section = b"X-Migadu-Spam-Score: 3.5\r\nX-Spam-Score: 9.9\r\n\r\n";
        assert_eq!(provider_spam_from_header_bytes(section), Some(3.5));
    }

    #[test]
    fn provider_spam_falls_back_to_generic_header_section() {
        let section = b"Subject: hi\r\nX-Spam-Score: 5.1\r\n\r\n";
        assert_eq!(provider_spam_from_header_bytes(section), Some(5.1));
    }

    #[test]
    fn provider_spam_header_section_ignores_malformed() {
        let section = b"X-Migadu-Spam-Score: not-a-number\r\n\r\n";
        assert_eq!(provider_spam_from_header_bytes(section), None);
    }

    #[test]
    fn header_value_from_bytes_is_case_insensitive_and_unfolds() {
        let section = b"x-migadu-spam-score: 2.0\r\nSubject: a\r\n  folded\r\n\r\n";
        assert_eq!(
            header_value_from_bytes(section, "X-Migadu-Spam-Score"),
            Some("2.0".to_string())
        );
        assert_eq!(
            header_value_from_bytes(section, "Subject"),
            Some("a folded".to_string())
        );
    }

    #[test]
    fn evidence_mailbox_access_is_read_only_examine() {
        assert_eq!(EVIDENCE_MAILBOX_OPEN_COMMAND, "EXAMINE");
    }

    #[test]
    fn evidence_raw_fetch_descriptor_uses_body_peek() {
        assert_eq!(
            EVIDENCE_RAW_FETCH_DESCRIPTOR, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])",
            "evidence raw capture must use BODY.PEEK[] to preserve unread state"
        );
        assert!(EVIDENCE_RAW_FETCH_DESCRIPTOR.contains("BODY.PEEK[]"));
        assert!(!EVIDENCE_RAW_FETCH_DESCRIPTOR.contains("BODY[]"));
    }

    #[test]
    fn evidence_header_search_query_allows_only_thread_headers_and_escapes_values() {
        assert_eq!(
            evidence_header_search_query("References", r#"<a" OR ALL \ "b@example.com>"#).unwrap(),
            r#"HEADER References "<a\" OR ALL \\ \"b@example.com>""#
        );
        assert_eq!(
            evidence_header_search_query("In-Reply-To", "<parent@example.com>").unwrap(),
            r#"HEADER In-Reply-To "<parent@example.com>""#
        );
    }

    #[test]
    fn evidence_header_search_query_rejects_subject_fallback_and_crlf() {
        assert!(evidence_header_search_query("Subject", "Contract").is_err());
        assert!(evidence_header_search_query("Message-ID", "<a@example.com>\r\nALL").is_err());
    }

    /// The dashboard reconnects and retries only a dead connection, so it
    /// must stay distinguishable from a server's answer.
    #[test]
    fn command_error_separates_a_dead_connection_from_a_server_answer() {
        use async_imap::error::Error;
        use std::io::{Error as IoError, ErrorKind};
        let context = || "EXAMINE INBOX".to_string();
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::UnexpectedEof,
        ] {
            let err = command_error(context(), Error::Io(IoError::from(kind)));
            assert!(matches!(err, ImapError::Connection(_)), "{kind:?}: {err}");
        }
        assert!(matches!(
            command_error(context(), Error::ConnectionLost),
            ImapError::Connection(_)
        ));
        for answer in [Error::No("try later".into()), Error::Bad("syntax".into())] {
            let err = command_error(context(), answer);
            assert!(matches!(err, ImapError::Protocol(_)), "{err}");
        }
        let text = command_error(context(), Error::Io(IoError::from(ErrorKind::BrokenPipe)));
        assert!(text.to_string().contains("EXAMINE INBOX: io: "), "{text}");
    }

    #[test]
    fn index_flag_name_matches_the_fetch_summary_spelling() {
        assert_eq!(index_flag_name("seen"), "Seen");
        assert_eq!(index_flag_name("\\Seen"), "Seen");
        assert_eq!(index_flag_name("flagged"), "Flagged");
        assert_eq!(index_flag_name("$Label"), "Custom(\"$Label\")");
        let fetched: Vec<String> = [async_imap::types::Flag::Seen]
            .iter()
            .map(|f| format!("{f:?}"))
            .collect();
        assert_eq!(fetched, vec![index_flag_name("seen")]);
    }

    #[test]
    fn test_map_flag_name_seen() {
        assert_eq!(map_flag_name("seen"), "\\Seen");
        assert_eq!(map_flag_name("SEEN"), "\\Seen");
        assert_eq!(map_flag_name("flagged"), "\\Flagged");
    }

    #[test]
    fn test_decode_rfc2047_plain_text() {
        assert_eq!(decode_rfc2047(b"Hello World"), "Hello World");
    }

    #[test]
    fn test_decode_rfc2047_q_encoding_utf8() {
        let input = b"=?utf-8?q?Ticket_Received_-_Palvelupyynt=C3=B6?=";
        let result = decode_rfc2047(input);
        assert_eq!(result, "Ticket Received - Palvelupyynt\u{00f6}");
    }

    #[test]
    fn test_decode_rfc2047_b_encoding_utf8() {
        let input = b"=?utf-8?b?SGVsbG8gV29ybGQ=?=";
        let result = decode_rfc2047(input);
        assert_eq!(result, "Hello World");
    }

    #[test]
    fn test_decode_rfc2047_mixed_plain_and_encoded() {
        let input = b"Re: =?utf-8?q?Ihre_Anfrage?= ist eingegangen!";
        let result = decode_rfc2047(input);
        assert_eq!(result, "Re: Ihre Anfrage ist eingegangen!");
    }

    #[test]
    fn test_decode_rfc2047_multiple_encoded_words() {
        let input = b"=?utf-8?q?Hello?= =?utf-8?q?_World?=";
        let result = decode_rfc2047(input);
        assert!(result.contains("Hello"));
        assert!(result.contains("World"));
    }

    /// Regression: Q-encoded text that starts with `=XX` (multibyte UTF-8
    /// sequences, accented chars, emoji bytes) used to be truncated because the
    /// naive `find("?=")` in `remaining[2..]` would fire on the `?=` formed by
    /// the `?` charset/encoding separator followed by the leading `=` of `=XX`.
    /// e.g. `=?UTF-8?Q?=C2=A1Ey!?=` → `¡Ey!`
    #[test]
    fn test_decode_rfc2047_q_starts_with_hex_escape() {
        // ¡ = U+00A1 = bytes C2 A1 in UTF-8; É = U+00C9 = bytes C3 89
        let input = b"=?UTF-8?Q?=C2=A1Ey!_=C3=89chal?=";
        let result = decode_rfc2047(input);
        assert_eq!(result, "\u{00A1}Ey! \u{00C9}chal");
    }

    /// Regression: base64-encoded subject should decode fully including when
    /// the base64 payload happens to pad with `=`.
    #[test]
    fn test_decode_rfc2047_b_encoding_with_padding() {
        use base64::Engine as _;
        // base64("📧 Inbox") — 📧 = F0 9F 93 A7
        let b64 = base64::engine::general_purpose::STANDARD.encode("📧 Inbox");
        let input = format!("=?UTF-8?B?{b64}?=");
        let result = decode_rfc2047(input.as_bytes());
        assert_eq!(result, "📧 Inbox");
    }

    /// Regression: uppercase charset/encoding identifiers must be accepted.
    #[test]
    fn test_decode_rfc2047_uppercase_encoding_label() {
        let input = b"=?UTF-8?Q?caf=C3=A9?=";
        let result = decode_rfc2047(input);
        assert_eq!(result, "caf\u{00e9}");
    }

    #[test]
    fn test_decode_q_encoding_underscore_to_space() {
        let decoded = decode_q_encoding("Hello_World");
        assert_eq!(decoded, b"Hello World");
    }

    #[test]
    fn test_decode_q_encoding_hex_escape() {
        let decoded = decode_q_encoding("caf=C3=A9");
        assert_eq!(String::from_utf8_lossy(&decoded), "caf\u{00e9}");
    }

    /// `read_imap_greeting` must consume the `* OK ...` line so that a
    /// subsequent `LOGIN` is not framed alongside greeting bytes still
    /// sitting in the buffer (the bug that took down mail.inbox.eu).
    #[tokio::test]
    async fn read_imap_greeting_drains_ok_line() {
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            server_io
                .write_all(b"* OK [CAPABILITY IMAP4rev1] greeting\r\n")
                .await
                .unwrap();
            // Hold the stream open so the client's read_response sees a full line.
            server_io
        });

        let mut client = async_imap::Client::new(client_io);
        let result = read_imap_greeting(&mut client, "test.example").await;
        assert!(result.is_ok(), "greeting drain failed: {result:?}");

        let _server_io = server.await.unwrap();
    }

    /// If the server closes immediately without sending a greeting, surface a
    /// clear `Connection` error rather than masquerading as auth failure.
    #[tokio::test]
    async fn read_imap_greeting_reports_connection_error_on_eof() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        // Drop the server side without writing anything → EOF.
        drop(server_io);

        let mut client = async_imap::Client::new(client_io);
        let err = read_imap_greeting(&mut client, "test.example")
            .await
            .expect_err("expected connection error on EOF greeting");
        match err {
            ImapError::Connection(msg) => {
                assert!(
                    msg.contains("test.example"),
                    "error should include host context: {msg}"
                );
            }
            other => panic!("expected Connection error, got: {other:?}"),
        }
    }

    /// One scripted server turn: the verb the client's next command must use
    /// and the lines to answer it with (`{tag}` becomes that command's tag).
    /// A command ending in a `{N}` literal gets the first line (the `+`
    /// continuation), then the server reads the N literal bytes and sends the
    /// remaining lines.
    pub(crate) struct Turn {
        pub(crate) verb: &'static str,
        pub(crate) reply: Vec<String>,
    }

    fn sasl_creds(password: &str, token: Option<&str>) -> AccountWithCredentials {
        use envelope_email_store::{Account, CachedToken, OAuthGrant};
        AccountWithCredentials {
            account: Account {
                id: "acc".into(),
                name: "Gmail".into(),
                username: "you@gmail.com".into(),
                domain: "gmail.com".into(),
                smtp_host: "smtp.gmail.com".into(),
                smtp_port: 465,
                imap_host: "imap.gmail.com".into(),
                imap_port: 993,
                smtp_username: None,
                imap_username: None,
                display_name: None,
                signature_text: None,
                signature_html: None,
                created_at: "2026-10-03T00:00:00Z".into(),
            },
            password: password.into(),
            smtp_password: None,
            imap_password: None,
            oauth: token.map(|t| OAuthGrant {
                provider: "google".into(),
                transport: "imap_xoauth2".into(),
                client_id: "cid".into(),
                authority: "https://accounts.google.com".into(),
                scopes: "https://mail.google.com/".into(),
                refresh_token: "r".into(),
                cache: Arc::new(std::sync::Mutex::new(CachedToken {
                    access_token: Some(t.into()),
                    expires_at: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
                })),
            }),
            server_tls: Default::default(),
        }
    }

    /// A server that greets, then plays Gmail's side of AUTHENTICATE XOAUTH2
    /// (`accept`) or LOGIN, and returns every line the client sent.
    async fn sasl_server(
        server_io: tokio::io::DuplexStream,
        accept: bool,
    ) -> tokio::task::JoinHandle<Vec<String>> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        tokio::spawn(async move {
            let (read_half, mut write_half) = tokio::io::split(server_io);
            let mut reader = BufReader::new(read_half);
            write_half.write_all(b"* OK scripted\r\n").await.unwrap();
            let mut lines = Vec::new();
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                return lines;
            }
            let tag = line.split_whitespace().next().unwrap().to_string();
            lines.push(line.trim_end().to_string());
            if line.contains("LOGIN") {
                write_half
                    .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                    .await
                    .unwrap();
                return lines;
            }
            write_half.write_all(b"+ \r\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            lines.push(line.trim_end().to_string());
            if accept {
                write_half
                    .write_all(format!("{tag} OK user authenticated\r\n").as_bytes())
                    .await
                    .unwrap();
            } else {
                write_half
                    .write_all(b"+ eyJzdGF0dXMiOiI0MDAiLCJzY2hlbWVzIjoiQmVhcmVyIn0=\r\n")
                    .await
                    .unwrap();
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                lines.push(line.trim_end().to_string());
                write_half
                    .write_all(
                        format!(
                            "{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            lines
        })
    }

    async fn sign_in(
        creds: &AccountWithCredentials,
        accept: bool,
    ) -> (Result<(), ImapError>, Vec<String>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = sasl_server(server_io, accept).await;
        let mut client = async_imap::Client::new(client_io);
        read_imap_greeting(&mut client, "scripted.test")
            .await
            .unwrap();
        let result = authenticate_client(client, creds, "scripted.test")
            .await
            .map(|_| ());
        (result, server.await.unwrap())
    }

    #[tokio::test]
    async fn oauth_accounts_sign_in_with_xoauth2() {
        use base64::Engine;
        let (result, lines) = sign_in(&sasl_creds("", Some("ya29.tok")), true).await;
        result.unwrap();
        assert!(lines[0].ends_with("AUTHENTICATE XOAUTH2"), "{lines:?}");
        let sent = base64::engine::general_purpose::STANDARD
            .decode(&lines[1])
            .unwrap();
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            "user=you@gmail.com\x01auth=Bearer ya29.tok\x01\x01"
        );
    }

    #[tokio::test]
    async fn a_rejected_token_gets_an_empty_reply_and_a_reauth_error() {
        let (result, lines) = sign_in(&sasl_creds("", Some("stale")), false).await;
        assert_eq!(
            lines[2], "",
            "the error challenge is answered with an empty line"
        );
        match result {
            Err(ImapError::Auth(message)) => {
                assert!(
                    message.contains("envelope accounts reauth you@gmail.com"),
                    "{message}"
                )
            }
            other => panic!("expected Auth, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn password_accounts_still_log_in() {
        let (result, lines) = sign_in(&sasl_creds("app-password", None), true).await;
        result.unwrap();
        assert!(lines[0].contains("LOGIN"), "{lines:?}");
    }

    #[tokio::test]
    async fn an_oauth_placeholder_is_never_sent_as_a_password() {
        for placeholder in ["oauth2:grant", r#"oauth2:v1:{"provider":"google"}"#] {
            let (result, lines) = sign_in(&sasl_creds(placeholder, None), true).await;
            assert!(matches!(result, Err(ImapError::Auth(_))), "{placeholder}");
            assert!(lines.is_empty(), "nothing reached the server: {lines:?}");
        }
    }

    /// Log in over an in-memory duplex against a server that plays `turns` in
    /// order. The server task fails if the client sends anything else, and
    /// returns the command lines it received after LOGIN.
    pub(crate) async fn scripted_session(
        turns: Vec<Turn>,
    ) -> (
        Session<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<String>>,
    ) {
        scripted_session_over(turns, |io| io).await
    }

    /// [`scripted_session`], with the client's end of the duplex wrapped.
    async fn scripted_session_over<T>(
        turns: Vec<Turn>,
        wrap: impl FnOnce(tokio::io::DuplexStream) -> T,
    ) -> (Session<T>, tokio::task::JoinHandle<Vec<String>>)
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
    {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (read_half, mut write_half) = tokio::io::split(server_io);
            let mut reader = BufReader::new(read_half);
            write_half.write_all(b"* OK scripted\r\n").await.unwrap();
            let mut received = Vec::new();
            let login = Turn {
                verb: "LOGIN",
                reply: vec!["{tag} OK LOGIN completed".into()],
            };
            for turn in std::iter::once(login).chain(turns) {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let mut words = line.split_whitespace();
                let tag = words.next().unwrap_or_default().to_string();
                let verb = words.next().unwrap_or_default().to_ascii_uppercase();
                let verb = if verb == "UID" {
                    format!(
                        "UID {}",
                        words.next().unwrap_or_default().to_ascii_uppercase()
                    )
                } else {
                    verb
                };
                assert_eq!(verb, turn.verb, "unexpected client command: {line:?}");
                if verb != "LOGIN" {
                    received.push(line.trim_end().to_string());
                }
                let mut reply = turn.reply.iter().map(|l| l.replace("{tag}", &tag));
                let literal_len = line
                    .trim_end()
                    .strip_suffix('}')
                    .and_then(|l| l.rsplit_once('{'))
                    .map(|(_, n)| n.parse::<usize>().unwrap());
                if let Some(len) = literal_len {
                    let cont = reply.next().unwrap();
                    write_half
                        .write_all(format!("{cont}\r\n").as_bytes())
                        .await
                        .unwrap();
                    let mut literal = vec![0u8; len + 2];
                    reader.read_exact(&mut literal).await.unwrap();
                }
                let rest: String = reply.map(|l| format!("{l}\r\n")).collect();
                write_half.write_all(rest.as_bytes()).await.unwrap();
            }
            received
        });

        let mut client = async_imap::Client::new(wrap(client_io));
        read_imap_greeting(&mut client, "scripted.test")
            .await
            .unwrap();
        let session = client
            .login("user", "pass")
            .await
            .map_err(|(e, _)| e)
            .unwrap();
        (session, server)
    }

    /// The client's end of a scripted connection, failing the test once it
    /// has been read more than `reads_left` times. A loop that keeps polling a
    /// dead connection never yields, so no timer could stop it.
    #[derive(Debug)]
    struct BoundedReads {
        io: tokio::io::DuplexStream,
        reads_left: usize,
    }

    impl tokio::io::AsyncRead for BoundedReads {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            assert!(self.reads_left > 0, "kept reading a dead connection");
            self.reads_left -= 1;
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for BoundedReads {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// The server dropped the connection halfway through its reply to an
    /// expunge. The old code threw each error away and polled again, and
    /// async-imap repeats a transport error on every poll, so a delete or a
    /// move hung at full CPU without a word in the log.
    #[tokio::test]
    async fn an_expunge_cut_off_mid_response_fails_instead_of_hanging() {
        for capability in ["IMAP4rev1 UIDPLUS", "IMAP4rev1"] {
            let verb = if capability.contains("UIDPLUS") {
                "UID EXPUNGE"
            } else {
                "EXPUNGE"
            };
            let (mut session, _server) = scripted_session_over(
                vec![
                    Turn {
                        verb: "CAPABILITY",
                        reply: vec![
                            format!("* CAPABILITY {capability}"),
                            "{tag} OK Capability completed".into(),
                        ],
                    },
                    Turn {
                        verb,
                        reply: vec![
                            "* 1 EXPUNGE".into(),
                            // Half a response, then the server hangs up.
                            "* 2 FETCH (UID 8 BODY[] {4096}".into(),
                            "Subject: cut off".into(),
                        ],
                    },
                ],
                |io| BoundedReads {
                    io,
                    reads_left: 100,
                },
            )
            .await;
            let err = expunge_uids_in(&mut session, &mut false, "7")
                .await
                .expect_err("a cut-off expunge read as done");
            assert!(err.to_string().contains(verb), "{err}");
        }
    }

    fn append_turn() -> Turn {
        Turn {
            verb: "APPEND",
            reply: vec![
                "+ OK".into(),
                "{tag} OK [APPENDUID 1 1] Append completed".into(),
            ],
        }
    }

    const DRAFT_RFC822: &[u8] = b"Subject: draft\r\n\r\nbody\r\n";

    /// Regression: the SPECIAL-USE lookup stopped reading the LIST reply at the
    /// `\Drafts` line. The tagged OK, plus any `* LIST` lines after Drafts,
    /// stayed on the connection, and the next APPEND read one of them where it
    /// expected the `+` continuation, so the first `envelope draft create` on a
    /// fresh home failed with "could not append mail to mailbox" (Dovecot
    /// 2.4.5). Drafts last still leaves the tagged OK behind.
    #[tokio::test]
    async fn drafts_special_use_lookup_leaves_connection_ready_for_append() {
        let drafts = r#"* LIST (\HasNoChildren \Drafts) "/" Drafts"#;
        let inbox = r#"* LIST (\HasNoChildren) "/" INBOX"#;
        let sent = r#"* LIST (\HasNoChildren \Sent) "/" Sent"#;
        for listing in [[drafts, inbox, sent], [inbox, sent, drafts]] {
            let mut reply: Vec<String> = listing.iter().map(|l| l.to_string()).collect();
            reply.push("{tag} OK List completed".into());
            let (mut session, server) = scripted_session(vec![
                Turn {
                    verb: "LIST",
                    reply,
                },
                append_turn(),
            ])
            .await;

            let found = drafts_special_use_folder_in(&mut session).await.unwrap();
            assert_eq!(found.as_deref(), Some("Drafts"), "{listing:?}");
            session
                .append("Drafts", Some(r"(\Draft)"), None, DRAFT_RFC822)
                .await
                .unwrap_or_else(|e| {
                    panic!("APPEND right after the SPECIAL-USE lookup {listing:?}: {e}")
                });
            server.await.unwrap();
        }
    }

    /// `envelope inbox --folder Sent` on Gmail sent `SELECT Sent` and failed
    /// with `[NONEXISTENT] Unknown Mailbox`. The typed name now resolves to
    /// the folder the server flags `\Sent`, ahead of a user label that merely
    /// looks like a sent folder.
    #[tokio::test]
    async fn typed_sent_resolves_to_the_flagged_gmail_folder() {
        let reply = vec![
            r#"* LIST (\HasNoChildren) "/" "INBOX""#.to_string(),
            r#"* LIST (\HasNoChildren) "/" "Sent Messages""#.to_string(),
            r#"* LIST (\HasChildren \Noselect) "/" "[Gmail]""#.to_string(),
            r#"* LIST (\All \HasNoChildren) "/" "[Gmail]/All Mail""#.to_string(),
            r#"* LIST (\HasNoChildren \Sent) "/" "[Gmail]/Sent Mail""#.to_string(),
            "{tag} OK Success".to_string(),
        ];
        let (mut session, server) = scripted_session(vec![Turn {
            verb: "LIST",
            reply,
        }])
        .await;
        let resolved = resolve_mailbox_in(&mut session, "Sent").await.unwrap();
        assert_eq!(resolved, "[Gmail]/Sent Mail");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn other_folder_names_resolve_without_a_round_trip() {
        let (mut session, server) = scripted_session(vec![]).await;
        for typed in ["Projects", "[Gmail]/Sent Mail", "INBOX.Sent"] {
            assert_eq!(
                resolve_mailbox_in(&mut session, typed).await.unwrap(),
                typed
            );
        }
        assert_eq!(
            resolve_mailbox_in(&mut session, "inbox").await.unwrap(),
            "INBOX"
        );
        assert!(server.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_alias_with_no_folder_says_so() {
        let (mut session, server) = scripted_session(vec![Turn {
            verb: "LIST",
            reply: vec![
                r#"* LIST (\HasNoChildren) "/" "INBOX""#.to_string(),
                "{tag} OK Success".to_string(),
            ],
        }])
        .await;
        let err = resolve_mailbox_in(&mut session, "Trash").await.unwrap_err();
        assert!(err.to_string().contains("no Trash folder"), "{err}");
        server.await.unwrap();
    }

    /// Same hazard for single-UID FETCH readers: taking the one FETCH item and
    /// dropping the stream leaves the tagged OK unread, and a later APPEND on
    /// the same session reads it in place of `+`.
    #[tokio::test]
    async fn list_unsubscribe_fetch_leaves_connection_ready_for_append() {
        let header = "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n";
        let mut turns = header_fetch_turns(&[&format!(
            "* 1 FETCH (UID 7 BODY[HEADER] {{{}}}\r\n{header})",
            header.len()
        )]);
        turns.push(append_turn());
        let (mut session, server) = scripted_session(turns).await;

        fetch_list_unsubscribe_headers_in(&mut session, "INBOX", 7)
            .await
            .expect("single-UID header FETCH");
        session
            .append("Drafts", Some(r"(\Draft)"), None, DRAFT_RFC822)
            .await
            .expect("APPEND right after a single-UID FETCH");
        server.await.unwrap();
    }

    // ── Over-cap messages: read and download part by part ────────────────

    const BIG_UID: u32 = 2379;
    /// UID 2379's real declared size: 1 MiB over the whole-message cap.
    const BIG_DECLARED_SIZE: u32 = 27_289_641;
    const BIG_HEADER: &str = "From: Counsel <counsel@example.com>\r\n\
        To: Tyler <tyler@example.com>\r\n\
        Cc: Paralegal <para@example.com>\r\n\
        Subject: Filing packet\r\n\
        Date: Fri, 25 Sep 2026 10:00:00 -0400\r\n\
        Message-ID: <big-filing@example.com>\r\n\
        References: <earlier@example.com>\r\n\
        X-Spam-Score: 1.5\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n";
    const TEXT_MIME: &str = "Content-Type: text/plain; charset=utf-8\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\r\n";
    const TEXT_BODY: &str = "Hello caf=C3=A9, the exhibit is attached.=\r\n Second line.";
    const HTML_MIME: &str =
        "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
    const HTML_BODY: &str = "<p>Hello café, the exhibit is attached.</p>";
    const PDF_MIME: &str = "Content-Type: application/pdf; name=\"exhibit.pdf\"\r\n\
        Content-Disposition: attachment; filename=\"exhibit.pdf\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\n";
    const PDF_BODY: &str = "JVBERi0xLjQKJcOkw7zDtsOfCjEgMCBvYmoKPDwvVHlwZS9DYXRhbG9nPj4KZW5k\r\n\
        b2JqCiUlRU9GCg==";
    const CSV_MIME: &str = "Content-Type: text/csv\r\n\
        Content-Disposition: attachment; filename=\"ledger.csv\"\r\n\r\n";
    const CSV_BODY: &str = "item,amount\r\ncafé,12.50";
    const EML_MIME: &str = "Content-Type: message/rfc822\r\n\
        Content-Disposition: attachment; filename=\"forwarded.eml\"\r\n\r\n";
    const EML_BODY: &str = "From: Old <old@example.com>\r\n\
        To: Tyler <tyler@example.com>\r\n\
        Subject: Earlier note\r\n\
        Message-ID: <earlier@example.com>\r\n\r\n\
        Earlier body.";

    /// The fixture as one RFC822 message, built from the same section strings
    /// the part-by-part server returns.
    fn big_rfc822() -> String {
        format!(
            "{BIG_HEADER}--outer\r\n\
             Content-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n\
             --alt\r\n{TEXT_MIME}{TEXT_BODY}\r\n\
             --alt\r\n{HTML_MIME}{HTML_BODY}\r\n\
             --alt--\r\n\r\n\
             --outer\r\n{PDF_MIME}{PDF_BODY}\r\n\
             --outer\r\n{CSV_MIME}{CSV_BODY}\r\n\
             --outer\r\n{EML_MIME}{EML_BODY}\r\n\
             --outer--\r\n"
        )
    }

    /// BODYSTRUCTURE for [`big_rfc822`], with `text_octets` as the declared
    /// size of the text/plain part.
    fn big_bodystructure(text_octets: usize) -> String {
        let envelope = "(\"Mon, 1 Sep 2026 09:00:00 +0000\" \"Earlier note\" \
            ((\"Old\" NIL \"old\" \"example.com\")) ((\"Old\" NIL \"old\" \"example.com\")) \
            ((\"Old\" NIL \"old\" \"example.com\")) ((\"Tyler\" NIL \"tyler\" \"example.com\")) \
            NIL NIL NIL \"<earlier@example.com>\")";
        format!(
            "(((\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" {text_octets} 2 NIL NIL NIL NIL)\
             (\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"8bit\" {} 1 NIL NIL NIL NIL) \
             \"alternative\" (\"boundary\" \"alt\") NIL NIL NIL)\
             (\"application\" \"pdf\" (\"name\" \"exhibit.pdf\") NIL NIL \"base64\" {} NIL \
             (\"attachment\" (\"filename\" \"exhibit.pdf\")) NIL NIL)\
             (\"text\" \"csv\" NIL NIL NIL \"8bit\" {} 2 NIL \
             (\"attachment\" (\"filename\" \"ledger.csv\")) NIL NIL)\
             (\"message\" \"rfc822\" NIL NIL NIL \"7bit\" {} {envelope} \
             (\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 13 1 NIL NIL NIL NIL) 6 NIL \
             (\"attachment\" (\"filename\" \"forwarded.eml\")) NIL NIL) \
             \"mixed\" (\"boundary\" \"outer\") NIL NIL NIL)",
            HTML_BODY.len(),
            PDF_BODY.len(),
            CSV_BODY.len(),
            EML_BODY.len(),
        )
    }

    fn literal(section: &str, data: &str) -> String {
        format!("BODY[{section}]<0> {{{}}}\r\n{data}", data.len())
    }

    fn select_turn() -> Turn {
        Turn {
            verb: "SELECT",
            reply: vec![
                "* 3000 EXISTS".into(),
                "* OK [UIDVALIDITY 1] UIDs valid".into(),
                "{tag} OK [READ-WRITE] Select completed".into(),
            ],
        }
    }

    fn fetch_turn(line: String) -> Turn {
        Turn {
            verb: "UID FETCH",
            reply: vec![line, "{tag} OK Fetch completed".into()],
        }
    }

    fn size_turn(size: usize) -> Turn {
        fetch_turn(format!("* 1 FETCH (UID {BIG_UID} RFC822.SIZE {size})"))
    }

    /// SELECT, the size preflight, then the structure and MIME-header fetches
    /// every over-cap read starts with.
    fn oversize_structure_turns(text_octets: usize) -> Vec<Turn> {
        oversize_turns_with(big_bodystructure(text_octets))
    }

    /// [`oversize_structure_turns`] serving `bodystructure` instead.
    fn oversize_turns_with(bodystructure: String) -> Vec<Turn> {
        vec![
            select_turn(),
            size_turn(BIG_DECLARED_SIZE as usize),
            fetch_turn(format!(
                "* 1 FETCH (UID {BIG_UID} FLAGS (\\Seen) BODYSTRUCTURE {bodystructure} {})",
                literal("HEADER", BIG_HEADER)
            )),
            fetch_turn(format!(
                "* 1 FETCH (UID {BIG_UID} {} {} {} {} {})",
                literal("1.1.MIME", TEXT_MIME),
                literal("1.2.MIME", HTML_MIME),
                literal("2.MIME", PDF_MIME),
                literal("3.MIME", CSV_MIME),
                literal("4.MIME", EML_MIME),
            )),
        ]
    }

    /// Every FETCH after the size preflight names `BODY.PEEK[<section>]`
    /// items only: never the whole message, never a `\Seen`-setting `BODY[`.
    fn assert_sections_only(commands: &[String]) {
        for command in commands.iter().filter(|c| c.contains("FETCH")).skip(1) {
            assert!(!command.contains("BODY[]"), "{command}");
            assert!(!command.contains("BODY.PEEK[]"), "{command}");
            assert!(!command.contains(" BODY["), "{command}");
        }
    }

    async fn read_whole(rfc822: &str) -> (Message, Option<Vec<u8>>, Vec<String>) {
        let (mut session, server) = scripted_session(vec![
            select_turn(),
            size_turn(rfc822.len()),
            fetch_turn(format!(
                "* 1 FETCH (UID {BIG_UID} FLAGS (\\Seen) BODY[] {{{}}}\r\n{rfc822})",
                rfc822.len()
            )),
        ])
        .await;
        let (message, raw) = fetch_message_with_raw_in(&mut session, "INBOX", BIG_UID)
            .await
            .expect("under-cap read")
            .expect("message");
        (message, raw, server.await.unwrap())
    }

    /// An agent copying a quarantined message out of another folder is held
    /// by its content: Gmail lists the message in `[Gmail]/All Mail` too.
    #[tokio::test]
    async fn a_quarantined_message_read_from_another_folder_is_held() {
        use crate::threat::persist::{QUARANTINE_FOLDER, held_of_fetch};
        const RFC822: &str =
            "Message-ID: <q@x>\r\nFrom: a@partner.example\r\nSubject: s\r\n\r\nbody\r\n";
        const ALL_MAIL: &str = "[Gmail]/All Mail";
        async fn read_all_mail() -> Option<(Message, Option<Vec<u8>>)> {
            let (mut session, server) = scripted_session(vec![
                select_turn(),
                size_turn(RFC822.len()),
                fetch_turn(format!(
                    "* 1 FETCH (UID {BIG_UID} FLAGS (\\Seen) BODY[] {{{}}}\r\n{RFC822})",
                    RFC822.len()
                )),
            ])
            .await;
            let fetched = fetch_message_with_raw_in(&mut session, ALL_MAIL, BIG_UID)
                .await
                .expect("under-cap read");
            server.await.unwrap();
            fetched
        }
        let db = envelope_email_store::Database::open_memory().unwrap();

        let held = held_of_fetch(&db, "acct-1", ALL_MAIL, BIG_UID, read_all_mail().await);
        assert_eq!(held.unwrap(), None);

        db.add_tag(
            "acct-1",
            "q@x",
            crate::threat::TAG_QUARANTINED,
            Some(7),
            Some(QUARANTINE_FOLDER),
        )
        .unwrap();
        let held = held_of_fetch(&db, "acct-1", ALL_MAIL, BIG_UID, read_all_mail().await);
        let held = held.unwrap();
        assert!(
            held.as_deref()
                .is_some_and(|r| r.contains(crate::threat::TAG_QUARANTINED)),
            "{held:?}"
        );

        let missing = held_of_fetch(&db, "acct-1", ALL_MAIL, BIG_UID, None);
        assert!(
            missing.unwrap_err().to_string().contains("not found"),
            "a UID the folder lacks is an error"
        );
    }

    async fn download_whole(rfc822: &str, filename: &str) -> DownloadedAttachment {
        let (mut session, server) = scripted_session(vec![
            select_turn(),
            size_turn(rfc822.len()),
            fetch_turn(format!(
                "* 1 FETCH (UID {BIG_UID} BODY[] {{{}}}\r\n{rfc822})",
                rfc822.len()
            )),
        ])
        .await;
        let downloaded = download_attachment_in(&mut session, BIG_UID, filename, "INBOX")
            .await
            .expect("under-cap download");
        server.await.unwrap();
        downloaded
    }

    /// Gmail slips flag updates for its newest messages into a FETCH reply
    /// for an old UID. Reads and downloads keep the UID they asked for.
    const UNSOLICITED: &str = "* 9 FETCH (UID 359054 FLAGS (\\Seen))";
    const WITH_ATTACHMENT: &str = "From: a@example.org\r\nTo: me@example.org\r\n\
Message-ID: <one@x>\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"notes.pdf\"\r\n\r\n%PDF-1.4\r\n\
--b--\r\n";

    fn reply_with_unsolicited_before(body_line: Option<String>) -> Vec<Turn> {
        let mut reply = vec![UNSOLICITED.to_string()];
        reply.extend(body_line);
        reply.push("{tag} OK Fetch completed".into());
        vec![
            select_turn(),
            size_turn(WITH_ATTACHMENT.len()),
            Turn {
                verb: "UID FETCH",
                reply,
            },
        ]
    }

    fn body_line(flags: &str) -> String {
        format!(
            "* 1 FETCH (UID {BIG_UID} {flags}BODY[] {{{}}}\r\n{WITH_ATTACHMENT})",
            WITH_ATTACHMENT.len()
        )
    }

    #[tokio::test]
    async fn a_message_read_ignores_an_unsolicited_fetch_for_another_uid() {
        let (mut session, server) = scripted_session(reply_with_unsolicited_before(Some(
            body_line("FLAGS (\\Seen) "),
        )))
        .await;
        let (message, raw) = fetch_message_with_raw_in(&mut session, "INBOX", BIG_UID)
            .await
            .expect("the requested UID's own response answers the read")
            .expect("message");
        server.await.unwrap();
        assert_eq!(message.uid, BIG_UID);
        assert_eq!(raw.as_deref(), Some(WITH_ATTACHMENT.as_bytes()));
    }

    #[tokio::test]
    async fn a_message_read_with_only_unsolicited_responses_finds_nothing() {
        let (mut session, server) = scripted_session(reply_with_unsolicited_before(None)).await;
        let found = fetch_message_with_raw_in(&mut session, "INBOX", BIG_UID)
            .await
            .expect("a completed FETCH without our UID is not an error");
        server.await.unwrap();
        assert!(found.is_none(), "{found:?}");
    }

    #[tokio::test]
    async fn an_attachment_download_ignores_an_unsolicited_fetch_for_another_uid() {
        let (mut session, server) =
            scripted_session(reply_with_unsolicited_before(Some(body_line("")))).await;
        let downloaded = download_attachment_in(&mut session, BIG_UID, "notes.pdf", "INBOX")
            .await
            .expect("the requested UID's own response answers the download");
        server.await.unwrap();
        assert_eq!(downloaded.filename, "notes.pdf");
    }

    #[tokio::test]
    async fn an_attachment_download_with_only_unsolicited_responses_is_not_found() {
        let (mut session, server) = scripted_session(reply_with_unsolicited_before(None)).await;
        let err = download_attachment_in(&mut session, BIG_UID, "notes.pdf", "INBOX")
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(matches!(err, ImapError::NotFound(BIG_UID)), "{err:?}");
    }

    /// Regression: `envelope read` on UID 2379 (RFC822.SIZE 27289641) failed
    /// with "declared RFC822.SIZE 27289641 exceeds 26214400 bytes", so the
    /// text body and attachment names of a large message could not be seen.
    #[tokio::test]
    async fn oversize_read_loads_text_parts_and_attachment_metadata_only() {
        let mut turns = oversize_structure_turns(TEXT_BODY.len());
        turns.push(fetch_turn(format!(
            "* 1 FETCH (UID {BIG_UID} {} {})",
            literal("1.1", TEXT_BODY),
            literal("1.2", HTML_BODY)
        )));
        let (mut session, server) = scripted_session(turns).await;

        let (partial, raw) = fetch_message_with_raw_in(&mut session, "INBOX", BIG_UID)
            .await
            .expect("over-cap read must load the message part by part")
            .expect("message");
        let commands = server.await.unwrap();

        assert!(raw.is_none(), "no complete RFC822 exists to scan");
        let json = serde_json::to_value(&partial).unwrap();
        assert_eq!(json["partial_fetch"]["declared_size"], BIG_DECLARED_SIZE);
        assert_eq!(
            partial.partial_fetch,
            Some(envelope_email_store::PartialFetch {
                declared_size: BIG_DECLARED_SIZE,
                fetch_cap: ingress::MAX_RFC822_MESSAGE_BYTES,
                attachment_sizes: "encoded_octets".into(),
            })
        );
        assert_sections_only(&commands);
        assert_eq!(
            commands.last().map(String::as_str),
            Some(
                "A0006 UID FETCH 2379 (UID BODY.PEEK[1.1]<0.26214401> BODY.PEEK[1.2]<0.26214401>)"
            ),
            "only the text/plain and text/html parts are fetched: {commands:#?}"
        );

        // Everything but attachment sizes matches a whole-message read.
        let (whole, whole_raw, whole_commands) = read_whole(&big_rfc822()).await;
        assert!(whole_raw.is_some());
        assert!(whole.partial_fetch.is_none());
        assert!(
            serde_json::to_value(&whole)
                .unwrap()
                .get("partial_fetch")
                .is_none(),
            "whole-message JSON keeps its shape"
        );
        assert_eq!(
            whole_commands.last().map(String::as_str),
            Some("A0004 UID FETCH 2379 (UID FLAGS BODY.PEEK[])"),
            "an under-cap read is unchanged"
        );
        assert_eq!(partial.text_body, whole.text_body);
        assert!(partial.text_body.as_deref().unwrap().contains("café"));
        assert_eq!(partial.html_body, whole.html_body);
        assert_eq!(partial.from_addr, whole.from_addr);
        assert_eq!(partial.to_addrs, whole.to_addrs);
        assert_eq!(partial.cc_addrs, whole.cc_addrs);
        assert_eq!(partial.subject, whole.subject);
        assert_eq!(partial.date, whole.date);
        assert_eq!(partial.message_id, whole.message_id);
        assert_eq!(partial.references, whole.references);
        assert_eq!(partial.flags, whole.flags);
        assert_eq!(partial.provider_spam, whole.provider_spam);
        let names = |m: &Message| {
            m.attachments
                .iter()
                .map(|a| (a.filename.clone(), a.content_type.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&partial), names(&whole));
        assert_eq!(
            names(&partial),
            [
                ("exhibit.pdf".to_string(), "application/pdf".to_string()),
                ("ledger.csv".to_string(), "text/csv".to_string()),
                ("forwarded.eml".to_string(), "message/rfc822".to_string()),
            ]
        );
        let sizes: Vec<u64> = partial.attachments.iter().map(|a| a.size).collect();
        assert_eq!(
            sizes,
            [PDF_BODY.len(), CSV_BODY.len(), EML_BODY.len()].map(|n| n as u64),
            "sizes are BODYSTRUCTURE octets"
        );
    }

    /// A text body part that is itself over the cap is refused, never truncated.
    #[tokio::test]
    async fn oversize_read_refuses_a_text_part_over_the_cap() {
        let too_big = ingress::MAX_RFC822_MESSAGE_BYTES as usize + 1;
        let (mut session, server) = scripted_session(oversize_structure_turns(too_big)).await;

        let err = fetch_message_with_raw_in(&mut session, "INBOX", BIG_UID)
            .await
            .expect_err("a text part over the cap must fail loud");
        drop(session);
        let commands = server.await.unwrap();

        let msg = err.to_string();
        assert!(msg.contains("UID 2379"), "{msg}");
        assert!(msg.contains("1.1"), "{msg}");
        assert!(msg.contains(&too_big.to_string()), "{msg}");
        assert!(msg.contains("per-part cap"), "{msg}");
        assert!(
            !commands.iter().any(|c| c.contains("BODY.PEEK[1.1]<")),
            "the oversize part is never fetched: {commands:#?}"
        );
    }

    /// Downloading from an over-cap message fetches only the named part and
    /// writes the same bytes a whole-message download would.
    #[tokio::test]
    async fn oversize_download_fetches_one_part_with_identical_bytes() {
        for (filename, section, body) in [
            ("exhibit.pdf", "2", PDF_BODY),
            ("ledger.csv", "3", CSV_BODY),
            ("forwarded.eml", "4", EML_BODY),
        ] {
            let mut turns = oversize_structure_turns(TEXT_BODY.len());
            turns.push(fetch_turn(format!(
                "* 1 FETCH (UID {BIG_UID} {})",
                literal(section, body)
            )));
            let (mut session, server) = scripted_session(turns).await;
            let partial = download_attachment_in(&mut session, BIG_UID, filename, "INBOX")
                .await
                .unwrap_or_else(|e| panic!("over-cap download of {filename}: {e}"));
            let commands = server.await.unwrap();

            assert_sections_only(&commands);
            assert_eq!(
                commands.last().unwrap(),
                &format!(
                    "A0006 UID FETCH 2379 (UID BODY.PEEK[{section}]<0.{}>)",
                    body.len() + 1
                ),
                "{filename}"
            );
            let whole = download_whole(&big_rfc822(), filename).await;
            assert!(!whole.bytes.is_empty(), "{filename}");
            assert_eq!(partial.bytes, whole.bytes, "{filename}");
            assert_eq!(partial.filename, whole.filename, "{filename}");
            assert_eq!(partial.content_type, whole.content_type, "{filename}");
            assert_eq!(partial.message_id, whole.message_id, "{filename}");
            assert_eq!(
                whole.content_fingerprint,
                crate::threat::content_fingerprint(big_rfc822().as_bytes()),
                "{filename}"
            );
            assert_eq!(
                partial.content_fingerprint, None,
                "no complete message to fingerprint: {filename}"
            );
        }
    }

    /// The download gate reads the message identity the scanner reads: a
    /// message with two Message-ID headers has no sole Message-ID.
    #[tokio::test]
    async fn download_reads_the_message_identity_the_scanner_reads() {
        let rfc822 = "From: a@example.org\r\nTo: me@example.org\r\n\
Message-ID: <first@x>\r\nMessage-ID: <second@x>\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"notes.pdf\"\r\n\r\n%PDF-1.4\r\n\
--b--\r\n";
        let downloaded = download_whole(rfc822, "notes.pdf").await;
        assert_eq!(downloaded.message_id, None);
        assert_eq!(
            downloaded.message_id,
            crate::threat::sole_message_id(rfc822.as_bytes())
        );
    }

    /// BODYSTRUCTURE for [`big_rfc822`] with one attachment's declared
    /// encoded size replaced.
    fn bodystructure_with_octets(encoding: &str, from: usize, to: usize) -> String {
        let old = format!("\"{encoding}\" {from} ");
        let structure = big_bodystructure(TEXT_BODY.len());
        assert!(structure.contains(&old), "{old}");
        structure.replacen(&old, &format!("\"{encoding}\" {to} "), 1)
    }

    /// An over-cap download is bounded by the decoded attachment limit, the
    /// one whole-message downloads use. Before any byte is fetched, a part
    /// whose encoded size could decode past it is refused: base64 decodes to at
    /// most 3/4 of its encoded size, other encodings to at most their size.
    #[tokio::test]
    async fn oversize_download_refuses_a_part_that_can_decode_past_the_limit() {
        let limit = ingress::MAX_ATTACHMENT_BYTES;
        for (filename, section, structure) in [
            (
                "exhibit.pdf",
                "2",
                // 3/4 of this is 1 byte over the limit.
                bodystructure_with_octets("base64", PDF_BODY.len(), limit / 3 * 4 + 4),
            ),
            (
                "ledger.csv",
                "3",
                bodystructure_with_octets("8bit", CSV_BODY.len(), limit + 1),
            ),
        ] {
            let (mut session, server) = scripted_session(oversize_turns_with(structure)).await;
            let err = download_attachment_in(&mut session, BIG_UID, filename, "INBOX")
                .await
                .expect_err("a part that can decode past the limit must be refused");
            drop(session);
            let commands = server.await.unwrap();

            let msg = err.to_string();
            assert!(msg.contains(filename), "{msg}");
            assert!(msg.contains(&limit.to_string()), "{msg}");
            assert!(msg.contains("attachment limit"), "{msg}");
            assert!(
                !commands
                    .iter()
                    .any(|c| c.contains(&format!("BODY.PEEK[{section}]<"))),
                "{commands:#?}"
            );
        }
    }

    /// Live case: UID 2379's PDF is 27,119,838 encoded bytes, over the 25 MiB
    /// message cap, but base64 of that size decodes to at most 20,339,878
    /// bytes, under the 20 MiB attachment limit. It must be fetched.
    #[tokio::test]
    async fn oversize_download_fetches_a_base64_part_over_the_message_cap() {
        const LIVE_PDF_OCTETS: usize = 27_119_838;
        let mut turns = oversize_turns_with(bodystructure_with_octets(
            "base64",
            PDF_BODY.len(),
            LIVE_PDF_OCTETS,
        ));
        turns.push(fetch_turn(format!(
            "* 1 FETCH (UID {BIG_UID} {})",
            literal("2", PDF_BODY)
        )));
        let (mut session, server) = scripted_session(turns).await;
        let partial = download_attachment_in(&mut session, BIG_UID, "exhibit.pdf", "INBOX")
            .await
            .expect("a base64 part that decodes under the limit is downloadable");
        let commands = server.await.unwrap();

        assert_eq!(
            commands.last().unwrap(),
            "A0006 UID FETCH 2379 (UID BODY.PEEK[2]<0.27119839>)",
            "fetched in one range bounded by the declared size"
        );
        let whole = download_whole(&big_rfc822(), "exhibit.pdf").await;
        assert_eq!(partial.bytes, whole.bytes);
    }

    /// A server that returns more bytes than BODYSTRUCTURE declared for the
    /// part is refused, not trusted.
    #[tokio::test]
    async fn oversize_download_refuses_a_part_longer_than_declared() {
        let declared = 10;
        let mut turns = oversize_turns_with(bodystructure_with_octets(
            "base64",
            PDF_BODY.len(),
            declared,
        ));
        turns.push(fetch_turn(format!(
            "* 1 FETCH (UID {BIG_UID} {})",
            literal("2", PDF_BODY)
        )));
        let (mut session, server) = scripted_session(turns).await;
        let err = download_attachment_in(&mut session, BIG_UID, "exhibit.pdf", "INBOX")
            .await
            .expect_err("more bytes than declared must be refused");
        drop(session);
        server.await.unwrap();

        let msg = err.to_string();
        assert!(msg.contains("part 2"), "{msg}");
        assert!(msg.contains(&format!("{declared}-byte")), "{msg}");
    }

    #[tokio::test]
    async fn oversize_download_reports_a_missing_attachment() {
        let (mut session, server) =
            scripted_session(oversize_structure_turns(TEXT_BODY.len())).await;
        let err = download_attachment_in(&mut session, BIG_UID, "nope.pdf", "INBOX")
            .await
            .expect_err("unknown filename");
        drop(session);
        server.await.unwrap();
        assert!(
            err.to_string()
                .contains("attachment 'nope.pdf' not found in UID 2379")
        );
    }

    /// The SELECT and `UID FETCH` turns of a List-Unsubscribe lookup, with
    /// `fetch_lines` as the untagged FETCH reply.
    fn header_fetch_turns(fetch_lines: &[&str]) -> Vec<Turn> {
        let mut fetch_reply: Vec<String> = fetch_lines.iter().map(|l| l.to_string()).collect();
        fetch_reply.push("{tag} OK Fetch completed".into());
        vec![
            Turn {
                verb: "SELECT",
                reply: vec![
                    "* 1 EXISTS".into(),
                    "* OK [UIDVALIDITY 1] UIDs valid".into(),
                    "{tag} OK [READ-WRITE] Select completed".into(),
                ],
            },
            Turn {
                verb: "UID FETCH",
                reply: fetch_reply,
            },
        ]
    }

    /// Serve `header` as UID 7's `BODY[HEADER]` and return what the
    /// List-Unsubscribe lookup made of it, asserting the FETCH used
    /// `BODY.PEEK` so the lookup never marks the message read.
    async fn list_unsubscribe_headers_from(header: &str) -> (Option<String>, Option<String>) {
        let (mut session, server) = scripted_session(header_fetch_turns(&[&format!(
            "* 1 FETCH (UID 7 BODY[HEADER] {{{}}}\r\n{header})",
            header.len()
        )]))
        .await;
        let found = fetch_list_unsubscribe_headers_in(&mut session, "INBOX", 7)
            .await
            .expect("List-Unsubscribe header FETCH");
        let commands = server.await.unwrap();
        let fetch = commands
            .iter()
            .find(|c| c.contains("UID FETCH"))
            .expect("client sent a UID FETCH");
        assert!(fetch.contains("BODY.PEEK[HEADER]"), "{fetch:?}");
        found
    }

    /// What `envelope unsubscribe` (dry run) would do with fetched headers.
    async fn dry_run_action(found: &(Option<String>, Option<String>)) -> (String, Option<String>) {
        let header = found.0.as_deref().expect("List-Unsubscribe header");
        let info = crate::unsubscribe::parse_list_unsubscribe(header, found.1.as_deref())
            .expect("parseable List-Unsubscribe header");
        let result = crate::unsubscribe::execute_unsubscribe(&info, false, None).await;
        assert_eq!(result.status, "dry_run");
        (result.method, result.url)
    }

    /// Regression: the lookup read `fetch.body()`, which holds only a
    /// `BODY[]` reply, so the `BODY[HEADER]` bytes were never seen and every
    /// message looked like it had no List-Unsubscribe header. mail-parser
    /// also parses List-Unsubscribe as an address list, so matching a Text
    /// value missed the field even when the bytes were there.
    #[tokio::test]
    async fn list_unsubscribe_fetch_returns_both_headers() {
        let header = "From: News <news@example.com>\r\n\
            Subject: This week\r\n\
            List-Unsubscribe: <mailto:unsub@example.com?subject=unsubscribe>, <https://example.com/unsub?id=123>\r\n\
            List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
            \r\n";
        let found = list_unsubscribe_headers_from(header).await;
        assert_eq!(
            found,
            (
                Some(
                    "<mailto:unsub@example.com?subject=unsubscribe>, <https://example.com/unsub?id=123>"
                        .to_string()
                ),
                Some("List-Unsubscribe=One-Click".to_string()),
            )
        );
        assert_eq!(
            dry_run_action(&found).await,
            (
                "https_post".to_string(),
                Some("https://example.com/unsub?id=123".to_string())
            )
        );
    }

    /// Folded fields come back unfolded (RFC 5322 §2.2.3: drop the CRLF, keep
    /// the whitespace), field names match in any case, and every URI in the
    /// list survives.
    #[tokio::test]
    async fn list_unsubscribe_fetch_unfolds_multi_uri_header() {
        let header = "Subject: digest\r\n\
            list-unsubscribe: <mailto:leave@lists.example.com>,\r\n \
            <https://lists.example.com/u?a=1&b=2>,\r\n\t<http://lists.example.com/legacy>\r\n\
            LIST-UNSUBSCRIBE-POST:\r\n List-Unsubscribe=One-Click\r\n\
            \r\n";
        let found = list_unsubscribe_headers_from(header).await;
        assert_eq!(
            found,
            (
                Some(
                    "<mailto:leave@lists.example.com>, <https://lists.example.com/u?a=1&b=2>,\t<http://lists.example.com/legacy>"
                        .to_string()
                ),
                Some("List-Unsubscribe=One-Click".to_string()),
            )
        );
        let info = crate::unsubscribe::parse_list_unsubscribe(
            found.0.as_deref().unwrap(),
            found.1.as_deref(),
        )
        .unwrap();
        assert_eq!(info.mailto_urls, ["mailto:leave@lists.example.com"]);
        assert_eq!(
            info.https_urls,
            [
                "https://lists.example.com/u?a=1&b=2",
                "http://lists.example.com/legacy"
            ]
        );
        assert_eq!(
            dry_run_action(&found).await,
            (
                "https_post".to_string(),
                Some("https://lists.example.com/u?a=1&b=2".to_string())
            )
        );
    }

    #[tokio::test]
    async fn list_unsubscribe_fetch_without_the_headers_returns_none() {
        let header = "From: a@example.com\r\nSubject: hi\r\n\r\n";
        assert_eq!(list_unsubscribe_headers_from(header).await, (None, None));
    }

    /// A reply that never carries the header section is an error, so a
    /// broken FETCH cannot pass for "this sender has no unsubscribe header".
    #[tokio::test]
    async fn list_unsubscribe_fetch_without_header_section_is_an_error() {
        let (mut session, server) =
            scripted_session(header_fetch_turns(&[r"* 1 FETCH (UID 7 FLAGS (\Seen))"])).await;
        let err = fetch_list_unsubscribe_headers_in(&mut session, "INBOX", 7)
            .await
            .expect_err("a FETCH reply with no BODY[HEADER] must not read as no header");
        assert!(matches!(err, ImapError::Protocol(_)), "{err:?}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn list_unsubscribe_fetch_of_missing_uid_is_not_found() {
        let (mut session, server) = scripted_session(header_fetch_turns(&[])).await;
        let err = fetch_list_unsubscribe_headers_in(&mut session, "INBOX", 7)
            .await
            .expect_err("an empty FETCH reply must not read as no header");
        assert!(matches!(err, ImapError::NotFound(7)), "{err:?}");
        server.await.unwrap();
    }

    #[test]
    fn unique_uid_from_ignores_uids_below_the_floor_and_requires_one_exact_match() {
        let h = |uid: u32, mid: Option<&str>| MessageHeader {
            uid,
            message_id: mid.map(str::to_string),
            size: None,
        };
        // `n:*` past the end returns the last message: it must not match.
        let past_end = [h(40, Some("m@x"))];
        assert_eq!(unique_uid_from(&past_end, "<m@x>", 41), None);
        let moved = [h(41, Some("other@x")), h(42, Some("m@x"))];
        assert_eq!(unique_uid_from(&moved, "<m@x>", 41), Some(42));
        let dup = [h(41, Some("m@x")), h(42, Some("m@x"))];
        assert_eq!(unique_uid_from(&dup, "m@x", 1), None);
    }

    // ── A refused read is an error, never an empty answer ───────────────
    //
    // async-imap 0.10.4 ends a SEARCH or FETCH at the tagged reply whatever
    // its status, and quietly at a dropped connection, so a refused read used
    // to come back empty and callers wrote from it.

    fn reply_turn(verb: &'static str, reply: &[&str]) -> Turn {
        Turn {
            verb,
            reply: reply.iter().map(|line| line.to_string()).collect(),
        }
    }

    /// SELECT or EXAMINE of a folder holding three messages.
    fn opened_turn(verb: &'static str) -> Turn {
        Turn {
            verb,
            reply: vec![
                "* 3 EXISTS".into(),
                "* OK [UIDVALIDITY 9] UIDs valid".into(),
                format!("{{tag}} OK {verb} completed"),
            ],
        }
    }

    /// How a server can end a FETCH without completing it, and what the
    /// error must then say.
    const REFUSED_FETCHES: [(&str, &[&str], &str); 3] = [
        (
            "NO",
            &["{tag} NO [UNAVAILABLE] Fetch backend down"],
            "the server refused it: NO [UNAVAILABLE] Fetch backend down",
        ),
        (
            "BAD",
            &["{tag} BAD Invalid fetch arguments"],
            "the server refused it: BAD Invalid fetch arguments",
        ),
        (
            "cut off",
            &["* 1 FETCH (UID 7 FLAGS ())"],
            "connection lost before the tagged reply",
        ),
    ];

    /// One read whose empty answer Envelope used to write from, against a
    /// server that answers its FETCH with `reply`. Each reads UID 7 of INBOX,
    /// or the folder's three messages by sequence number.
    async fn refused_fetch(which: &str, reply: &[&str]) -> Result<(), ImapError> {
        let uid_fetch = || reply_turn("UID FETCH", reply);
        let sized = |size: u32| fetch_turn(format!("* 1 FETCH (UID 7 RFC822.SIZE {size})"));
        let found = || reply_turn("UID SEARCH", &["* SEARCH 7", "{tag} OK Search completed"]);
        let turns = match which {
            "summaries" => vec![opened_turn("EXAMINE"), reply_turn("FETCH", reply)],
            "inbox" => vec![opened_turn("SELECT"), reply_turn("FETCH", reply)],
            "message size" => vec![opened_turn("SELECT"), uid_fetch()],
            "message" => vec![opened_turn("SELECT"), sized(20), uid_fetch()],
            "large message" => vec![
                opened_turn("SELECT"),
                sized(ingress::MAX_RFC822_MESSAGE_BYTES + 1),
                uid_fetch(),
            ],
            "raw sizes" | "raw bodies" | "message ids" => vec![uid_fetch()],
            "probe" => vec![opened_turn("SELECT"), uid_fetch()],
            "exact message id" | "search" => vec![opened_turn("SELECT"), found(), uid_fetch()],
            _ => unreachable!("{which}"),
        };
        let (mut session, server) = scripted_session(turns).await;
        let s = &mut session;
        let result = match which {
            "summaries" => fetch_folder_summaries_read_only_in(s, "INBOX", 50)
                .await
                .map(drop),
            "inbox" => fetch_inbox_in(s, "INBOX", 50).await.map(drop),
            "message size" | "message" | "large message" => {
                fetch_message_with_raw_in(s, "INBOX", 7).await.map(drop)
            }
            "raw sizes" => declared_raw_message_sizes_in(s, "INBOX", "7")
                .await
                .map(drop),
            "raw bodies" => {
                let sizes = [RawMessageSize { uid: 7, size: 20 }];
                fetch_raw_messages_preflighted_in(s, "INBOX", "7", &sizes)
                    .await
                    .map(drop)
            }
            "message ids" => fetch_message_headers_in(s, "INBOX", "7").await.map(drop),
            "probe" => probe_uid_in(s, "INBOX", 7).await.map(drop),
            "exact message id" => {
                find_uids_by_exact_message_id_in(s, "INBOX", "a@b.test", MessageIdSearch::Standard)
                    .await
                    .map(drop)
            }
            "search" => search_in(s, "INBOX", "FROM a@b.test", 5).await.map(drop),
            _ => unreachable!("{which}"),
        };
        drop(session);
        server.await.unwrap();
        result
    }

    /// What each read became: the inbox refresh rewrote the index from an
    /// empty answer, snooze moved a message it could not read, backup and
    /// evidence archived folders without their mail, migrate reported
    /// nothing to copy, the draft and Sent-copy lookups found nothing and
    /// appended again, and a draft discard took a refused probe for a draft
    /// already gone. Each read now fails with the command, the folder and
    /// the server's words.
    #[tokio::test]
    async fn a_refused_fetch_is_an_error_never_an_empty_answer() {
        let mut wrong = Vec::new();
        for (which, label) in [
            ("summaries", "FETCH INBOX 1:3"),
            ("inbox", "FETCH INBOX 1:3"),
            ("message size", "UID FETCH INBOX 7"),
            ("message", "UID FETCH INBOX 7"),
            ("large message", "UID FETCH INBOX 7"),
            ("raw sizes", "UID FETCH INBOX 7"),
            ("raw bodies", "UID FETCH INBOX 7"),
            ("message ids", "UID FETCH INBOX 7"),
            ("probe", "UID FETCH INBOX 7"),
            ("exact message id", "UID FETCH INBOX 7"),
            ("search", "UID FETCH INBOX 7"),
        ] {
            for (name, reply, expected) in REFUSED_FETCHES {
                match refused_fetch(which, reply).await {
                    Err(e) if e.to_string().contains(label) && e.to_string().contains(expected) => {
                    }
                    other => wrong.push(format!("{which}: {name}: {other:?}")),
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// One read that starts with a `UID SEARCH`, against a server that
    /// answers that search with `reply`.
    async fn refused_search(which: &str, reply: &[&str]) -> Result<(), ImapError> {
        let mut turns = Vec::new();
        if !matches!(which, "uid list" | "evidence") {
            turns.push(opened_turn("SELECT"));
        }
        turns.push(reply_turn("UID SEARCH", reply));
        let (mut session, server) = scripted_session(turns).await;
        let s = &mut session;
        let result = match which {
            "uid list" => list_selected_uids_in(s).await.map(drop),
            "find uid" => {
                find_uid_by_message_id_in(s, "INBOX", "a@b.test", MessageIdSearch::Standard)
                    .await
                    .map(drop)
            }
            "exact message id" => {
                find_uids_by_exact_message_id_in(s, "INBOX", "a@b.test", MessageIdSearch::Standard)
                    .await
                    .map(drop)
            }
            "evidence" => evidence_search_selected_uids_in(s, "FROM a@b.test")
                .await
                .map(drop),
            "search" => search_in(s, "INBOX", "FROM a@b.test", 5).await.map(drop),
            _ => unreachable!("{which}"),
        };
        drop(session);
        server.await.unwrap();
        result
    }

    /// The same for SEARCH, where a refusal read as "no match": backup and
    /// migrate listed an empty folder, unsnooze moved the stored UID, a
    /// restore or migrate found no copy in the destination and appended a
    /// second one, and evidence bundled nothing. A cut-off search is a short
    /// answer, and an OK with no SEARCH response breaks RFC 3501; both fail.
    #[tokio::test]
    async fn a_refused_search_is_an_error_never_no_match() {
        let cases: [(&str, &[&str], &str); 4] = [
            (
                "NO",
                &["{tag} NO [UNAVAILABLE] backend down"],
                "the server refused it: NO [UNAVAILABLE] backend down",
            ),
            (
                "BAD",
                &["{tag} BAD Unknown criteria"],
                "the server refused it: BAD Unknown criteria",
            ),
            (
                "cut off",
                &["* SEARCH 7"],
                "connection lost before the tagged reply",
            ),
            (
                "no answer",
                &["{tag} OK Search completed"],
                "the server said OK but sent no SEARCH response",
            ),
        ];
        let mut wrong = Vec::new();
        for (which, label) in [
            ("uid list", "UID SEARCH ALL"),
            ("find uid", "UID SEARCH HEADER Message-ID"),
            ("exact message id", "UID SEARCH HEADER Message-ID"),
            ("evidence", "UID SEARCH FROM a@b.test"),
            ("search", "UID SEARCH FROM a@b.test"),
        ] {
            for (name, reply, expected) in cases {
                match refused_search(which, reply).await {
                    Err(e) if e.to_string().contains(label) && e.to_string().contains(expected) => {
                    }
                    other => wrong.push(format!("{which}: {name}: {other:?}")),
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What iCloud answers when a search matches nothing.
    const OK_WITHOUT_SEARCH: &[&str] = &["{tag} OK Search completed"];
    const ICLOUD_QUERY: &str =
        r#"UID SEARCH OR HEADER Message-ID "<a@b.test>" HEADER Message-ID "a@b.test""#;

    /// Both Message-ID lookups on `host`, each against a server that answers
    /// the search with `reply` and holds UID 4 (`a@b.test`) and UID 9
    /// (`xa@b.test`): the first hit, the exact hits and the searches sent.
    async fn message_id_lookups(
        host: &str,
        reply: &[&str],
    ) -> (
        Result<Option<u32>, ImapError>,
        Result<Vec<u32>, ImapError>,
        Vec<String>,
    ) {
        let search = MessageIdSearch::for_host(host);
        let (mut session, server) =
            scripted_session(vec![opened_turn("SELECT"), reply_turn("UID SEARCH", reply)]).await;
        let first = find_uid_by_message_id_in(&mut session, "Sent", "a@b.test", search).await;
        drop(session);
        let mut searches = vec![server.await.unwrap()[1].clone()];

        let mut turns = vec![opened_turn("SELECT"), reply_turn("UID SEARCH", reply)];
        if reply.len() > 1 {
            let header = |seq: u32, uid: u32, id: &str| {
                let header = format!("Message-ID: <{id}>\r\n\r\n");
                format!(
                    "* {seq} FETCH (UID {uid} RFC822.SIZE 100 BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n{header})",
                    header.len()
                )
            };
            turns.push(reply_turn(
                "UID FETCH",
                &[
                    &header(1, 4, "a@b.test"),
                    &header(2, 9, "xa@b.test"),
                    "{tag} OK Fetch completed",
                ],
            ));
        }
        let (mut session, server) = scripted_session(turns).await;
        let exact =
            find_uids_by_exact_message_id_in(&mut session, "Sent", "a@b.test", search).await;
        drop(session);
        searches.push(server.await.unwrap()[1].clone());
        (first, exact, searches)
    }

    /// iCloud matches the whole header value, so a search for the bare ID
    /// finds nothing even when the folder holds the message, and it answers
    /// a search with no match with OK and no SEARCH response.
    #[tokio::test]
    async fn icloud_is_asked_for_the_message_id_in_its_angle_brackets() {
        for host in ["imap.mail.me.com", "IMAP.mail.me.com "] {
            let (first, exact, searches) =
                message_id_lookups(host, &["* SEARCH 4 9", "{tag} OK Search completed"]).await;
            assert_eq!(first.unwrap(), Some(4));
            assert_eq!(exact.unwrap(), vec![4]);
            assert!(
                searches.iter().all(|s| s.ends_with(ICLOUD_QUERY)),
                "{searches:?}"
            );

            let (first, exact, searches) = message_id_lookups(host, OK_WITHOUT_SEARCH).await;
            assert_eq!(first.unwrap(), None);
            assert_eq!(exact.unwrap(), Vec::<u32>::new());
            assert!(
                searches.iter().all(|s| s.ends_with(ICLOUD_QUERY)),
                "{searches:?}"
            );
        }
    }

    #[tokio::test]
    async fn icloud_refused_or_cut_off_lookups_still_fail() {
        for (reply, expected) in [
            ("{tag} NO [UNAVAILABLE] backend down", "backend down"),
            ("{tag} BAD Unknown criteria", "Unknown criteria"),
            ("* SEARCH 7", "connection lost before the tagged reply"),
        ] {
            let (first, exact, _) = message_id_lookups("imap.mail.me.com", &[reply]).await;
            for error in [first.unwrap_err(), exact.unwrap_err()] {
                assert!(error.to_string().contains(expected), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn other_hosts_keep_the_plain_query_and_the_strict_answer() {
        for host in ["imap.mail.me.com.example", "imap.example.test"] {
            let (first, exact, searches) = message_id_lookups(host, OK_WITHOUT_SEARCH).await;
            for error in [first.unwrap_err(), exact.unwrap_err()] {
                assert!(error.to_string().contains("no SEARCH response"), "{error}");
            }
            assert!(
                searches
                    .iter()
                    .all(|s| s.ends_with(r#"UID SEARCH HEADER Message-ID "a@b.test""#)),
                "{searches:?}"
            );
        }
    }

    /// Gmail interleaves unsolicited FETCH updates (no RFC822.SIZE) for its
    /// newest messages into a size query for an old UID. They are ignored;
    /// the requested UID's own response still has to carry the size.
    #[tokio::test]
    async fn unsolicited_fetch_for_another_uid_does_not_trip_the_size_guard() {
        let unsolicited = "* 9 FETCH (UID 359054 FLAGS (\\Seen))";
        let (mut session, server) = scripted_session(vec![reply_turn(
            "UID FETCH",
            &[
                unsolicited,
                "* 1 FETCH (UID 7 RFC822.SIZE 20)",
                "{tag} OK Fetch completed",
            ],
        )])
        .await;
        let sizes = declared_raw_message_sizes_in(&mut session, "INBOX", "7")
            .await
            .unwrap();
        drop(session);
        server.await.unwrap();
        assert_eq!(sizes, vec![RawMessageSize { uid: 7, size: 20 }]);

        let (mut session, server) = scripted_session(vec![reply_turn(
            "UID FETCH",
            &[
                unsolicited,
                "* 1 FETCH (UID 7 FLAGS ())",
                "{tag} OK Fetch completed",
            ],
        )])
        .await;
        let err = declared_raw_message_sizes_in(&mut session, "INBOX", "7")
            .await
            .unwrap_err();
        drop(session);
        server.await.unwrap();
        assert!(err.to_string().contains("refused for UID 7"), "{err}");
    }

    #[test]
    fn uid_set_membership() {
        assert!(uid_set_contains("7", 7) && !uid_set_contains("7", 8));
        assert!(uid_set_contains("1,4:6", 5) && !uid_set_contains("1,4:6", 7));
        assert!(uid_set_contains("6:4", 5));
        assert!(uid_set_contains("5:*", 359054) && !uid_set_contains("5:*", 4));
    }

    /// A completed read still answers as before, and an unsolicited FETCH
    /// for another message (a flag change from another client) never
    /// becomes a summary of its own.
    #[tokio::test]
    async fn a_completed_search_still_answers_and_ignores_unsolicited_fetches() {
        let envelope = "(NIL \"Hello\" ((NIL NIL \"ana\" \"example.com\")) NIL NIL \
            ((NIL NIL \"me\" \"example.com\")) NIL NIL NIL \"<m7@example.com>\")";
        let (mut session, server) = scripted_session(vec![
            opened_turn("SELECT"),
            reply_turn("UID SEARCH", &["* SEARCH 7", "{tag} OK Search completed"]),
            Turn {
                verb: "UID FETCH",
                reply: vec![
                    "* 2 FETCH (UID 5 FLAGS (\\Seen))".into(),
                    format!("* 3 FETCH (UID 7 FLAGS () RFC822.SIZE 20 ENVELOPE {envelope})"),
                    "{tag} OK Fetch completed".into(),
                ],
            },
        ])
        .await;
        let found = search_in(&mut session, "INBOX", "FROM ana@example.com", 5)
            .await
            .unwrap();
        drop(session);
        server.await.unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].uid, 7);
        assert_eq!(found[0].subject, "Hello");
        assert_eq!(found[0].from_addr, "ana@example.com");
    }
}
