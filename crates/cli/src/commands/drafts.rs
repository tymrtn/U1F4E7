// Copyright (c) 2026 Tyler Martin
// Licensed under FSL-1.1-ALv2 (see LICENSE)

use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use envelope_email_store::Database;
use envelope_email_store::credential_store::{self, CredentialBackend};
// The truthful persisted status for `draft show` and the draft envelope: sent,
// pending_review, queued (a `draft` with a schedule) and drafted never collapse.
use envelope_email_store::models::{
    AccountWithCredentials, AttachmentMeta, Draft, MessageSummary, canonical_message_id,
};
use envelope_email_store::send_attempts::display_status as draft_display_status;
use envelope_email_transport::compose::{
    self, ContextBlock, DEFAULT_PREVIEW_WORD_LIMIT, DraftKind,
};
use envelope_email_transport::detect_drafts_folder;
use envelope_email_transport::imap;
use envelope_email_transport::outbound::SendSurface;
use envelope_email_transport::reply;
use envelope_email_transport::smtp::{Attachment, message_id_for_address};
use lettre::message::{Mailbox, Mailboxes};
use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address as BuilderAddress;
use tracing::{info, warn};

use super::agent_context;
use super::attachments::{attachment_summaries, decode_attachments, snapshot_attachments};
use super::authored_body::{AuthoredBody, attach_notice};
use super::common::{resolve_account, setup_credentials};
use super::re_subject_guard::check_new_re_subject_guard;
use super::ui;

// The source-aware Sent-folder proof resolver is shared with the scheduled-send
// sweep (which lives in the dashboard crate) so every real SMTP path — immediate
// CLI/MCP and the background sweep alike — resolves Sent copies through the SAME
// implementation. Re-exported so existing `crate::commands::drafts::*` call sites
// keep resolving to it.
#[cfg(test)]
pub(crate) use envelope_email_transport::sent_proof::{
    SentCopyDecision, decide_sent_copy_action, determine_copy_source, provider_auto_saves_sent,
};
pub(crate) use envelope_email_transport::sent_proof::{
    SentMailProof, resolve_sent_copy_after_send,
};

/// CLI presentation for a [`SentMailProof`]: the dashboard message URL and UI
/// block. Kept in the CLI (not the transport crate) because it depends on the
/// CLI `ui` routing helpers.
pub(crate) trait SentMailProofUi {
    fn message_url(&self, account_id: &str) -> Option<String>;
    fn ui(&self, account_id: &str) -> serde_json::Value;
}

impl SentMailProofUi for SentMailProof {
    fn message_url(&self, account_id: &str) -> Option<String> {
        let folder = self.folder.as_deref()?;
        let uid = self.uid?;
        ui::message_ui(account_id, uid, folder)
            .get("message_url")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    }

    fn ui(&self, account_id: &str) -> serde_json::Value {
        match (self.folder.as_deref(), self.uid) {
            (Some(folder), Some(uid)) => ui::message_ui(account_id, uid, folder),
            _ => ui::account_ui(account_id),
        }
    }
}

fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

pub(crate) fn draft_dashboard_path(account_id: &str, draft_id: &str) -> String {
    format!(
        "/accounts/{}/drafts/{}",
        encode_path_segment(account_id),
        encode_path_segment(draft_id)
    )
}

fn draft_dashboard_url_with_base(base_url: &str, account_id: &str, draft_id: &str) -> String {
    format!(
        "{}{}",
        base_url.trim_end_matches('/'),
        draft_dashboard_path(account_id, draft_id)
    )
}

pub(crate) fn draft_dashboard_url(account_id: &str, draft_id: &str) -> String {
    // Use the same live-discovered origin as nested UI metadata, never a stale
    // configured dashboard hostname.
    draft_dashboard_url_with_base(&ui::dashboard_base(), account_id, draft_id)
}

/// Strip surrounding angle brackets from a Message-ID (`<id>` → `id`).
pub(crate) fn strip_brackets(s: &str) -> String {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

pub(crate) fn sent_mail_proof_json(account_id: &str, proof: &SentMailProof) -> serde_json::Value {
    serde_json::json!({
        "folder": proof.folder,
        "uid": proof.uid,
        "message_url": proof.message_url(account_id),
        "lookup_status": proof.lookup_status,
        "lookup_error": proof.lookup_error,
        "copy_source": proof.copy_source,
        "ui": proof.ui(account_id),
    })
}

/// Project a resolved [`SentMailProof`] into the two convenience proof objects
/// (`provider_sent_copy`, `client_appended_copy`) that every CLI/MCP actual-send
/// output advertises. Populated STRICTLY by `copy_source`:
/// - `provider_sent_copy` only when the copy was observed provider-side
///   (`copy_source == "provider"`);
/// - `client_appended_copy` only for a client IMAP-APPEND archive
///   (`copy_source == "client_appended"`).
///
/// `unresolved` and `not_attempted` yield `None` for both — an unresolved lookup
/// is never presented as provider proof (upholding the contract's
/// generic-provider-null guarantee). The canonical `sent_mail` object still
/// truthfully exposes `copy_source`, folder, uid, and lookup status. Centralized
/// so the four actual-send call sites (CLI send, MCP send/reply, durable draft
/// send) cannot drift.
pub(crate) fn sent_copy_convenience_objects(
    account_id: &str,
    proof: &SentMailProof,
) -> (Option<serde_json::Value>, Option<serde_json::Value>) {
    let provider_sent_copy =
        (proof.copy_source == "provider").then(|| sent_mail_proof_json(account_id, proof));
    let client_appended_copy =
        (proof.copy_source == "client_appended").then(|| sent_mail_proof_json(account_id, proof));
    (provider_sent_copy, client_appended_copy)
}

/// Build a full RFC822 draft supporting HTML, References, In-Reply-To, and an
/// explicit (preserved) Message-ID.
///
/// Passing `message_id = Some(bare_id)` preserves a stable Message-ID across
/// draft modify/send cycles; passing `None` generates one on the sender's
/// domain.
/// Returns `(rfc822_bytes, message_id_header_value)` where the returned value
/// includes angle brackets as written to the message.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rfc822_full(
    from: &str,
    to: &str,
    subject: &str,
    text: Option<&str>,
    html: Option<&str>,
    cc: Option<&str>,
    bcc: Option<&str>,
    in_reply_to: Option<&str>,
    references: &[String],
    message_id: Option<&str>,
    attachments: &[Attachment],
) -> Result<(Vec<u8>, String)> {
    let (from_address, from_email) = builder_from_address(from)?;
    let mut builder = MessageBuilder::new().from(from_address).subject(subject);
    if !to.trim().is_empty() {
        builder = builder.to(builder_address_list(to, "to")?);
    }

    if let Some(cc_addr) = cc {
        if !cc_addr.trim().is_empty() {
            builder = builder.cc(builder_address_list(cc_addr, "cc")?);
        }
    }
    if let Some(bcc_addr) = bcc {
        if !bcc_addr.trim().is_empty() {
            builder = builder.bcc(builder_address_list(bcc_addr, "bcc")?);
        }
    }
    if let Some(irt) = in_reply_to {
        if !irt.trim().is_empty() {
            builder = builder.in_reply_to(strip_brackets(irt));
        }
    }
    if !references.is_empty() {
        let bare: Vec<String> = references.iter().map(|r| strip_brackets(r)).collect();
        builder = builder.references(bare);
    }
    let message_id = match message_id.map(strip_brackets) {
        Some(mid) if !mid.trim().is_empty() => mid,
        _ => message_id_for_address(&from_email),
    };
    builder = builder.message_id(message_id);

    builder = match (text, html) {
        (Some(t), Some(h)) => builder.text_body(t).html_body(h),
        (Some(t), None) => builder.text_body(t),
        (None, Some(h)) => builder.html_body(h),
        (None, None) => builder.text_body(""),
    };

    for att in attachments {
        builder = builder.attachment(
            att.content_type.clone(),
            att.filename.clone(),
            att.data.clone(),
        );
    }

    let rfc822 = builder
        .write_to_string()
        .context("failed to build RFC822 message")?;

    let message_id = rfc822
        .lines()
        .find(|l| l.to_lowercase().starts_with("message-id:"))
        .map(|l| {
            l.split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();

    Ok((compose::normalize_crlf(rfc822.as_bytes()), message_id))
}

/// Build an RFC822-formatted draft message suitable for IMAP APPEND.
///
/// Returns (rfc822_bytes, message_id).
fn build_rfc822_draft(
    from: &str,
    to: &str,
    subject: Option<&str>,
    body: Option<&str>,
    cc: Option<&str>,
    bcc: Option<&str>,
    in_reply_to: Option<&str>,
    attachments: &[Attachment],
) -> Result<(Vec<u8>, String)> {
    let (from_address, from_email) = builder_from_address(from)?;
    let mut builder = MessageBuilder::new()
        .from(from_address)
        .subject(subject.unwrap_or(""))
        .message_id(message_id_for_address(&from_email));

    if !to.trim().is_empty() {
        builder = builder.to(builder_address_list(to, "to")?);
    }

    if let Some(cc_addr) = cc {
        if !cc_addr.trim().is_empty() {
            builder = builder.cc(builder_address_list(cc_addr, "cc")?);
        }
    }

    if let Some(bcc_addr) = bcc {
        if !bcc_addr.trim().is_empty() {
            builder = builder.bcc(builder_address_list(bcc_addr, "bcc")?);
        }
    }

    if let Some(irt) = in_reply_to {
        builder = builder.in_reply_to(irt);
    }

    let text = body.unwrap_or("");
    builder = builder.text_body(text);

    for att in attachments {
        builder = builder.attachment(
            att.content_type.clone(),
            att.filename.clone(),
            att.data.clone(),
        );
    }

    let rfc822 = builder
        .write_to_string()
        .context("failed to build RFC822 message")?;

    // Extract the Message-ID from the generated RFC822
    let message_id = rfc822
        .lines()
        .find(|l| l.to_lowercase().starts_with("message-id:"))
        .map(|l| {
            l.split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();

    Ok((compose::normalize_crlf(rfc822.as_bytes()), message_id))
}

/// Convert an RFC5322 mailbox list into `mail-builder`'s address-list type.
///
/// `mail-builder` treats a raw string as one mailbox, so passing
/// `"a@example.com, b@example.com"` directly produces an invalid single address.
/// Parse with lettre's RFC5322 mailbox-list parser first, then hand
/// mail-builder an explicit list so draft RFC822 matches SMTP send behavior.
/// Parse a `From:` header value into a single mail-builder address.
///
/// The incoming `from` string is already a fully-formed RFC5322 mailbox — either
/// the account default produced by [`account_from_header`] (e.g.
/// `"Display Name" <user@example.test>`) or an explicit `--from` override. It must
/// be parsed into `(display_name, email)` parts so mail-builder can re-serialize
/// it safely; passing the preformatted string to `MessageBuilder::from` treats the
/// whole thing as a bare address and double-wraps it into `<Display Name <addr>>`
/// (issue #81).
/// The sender as a mail-builder address, plus its bare email for the
/// Message-ID domain.
fn builder_from_address(from: &str) -> Result<(BuilderAddress<'static>, String)> {
    let mailboxes = from
        .parse::<Mailboxes>()
        .with_context(|| "invalid from address")?;
    let mailbox = mailboxes
        .iter()
        .next()
        .with_context(|| "from address is empty")?;
    let email = mailbox.email.to_string();
    Ok((
        BuilderAddress::new_address(mailbox.name.clone(), email.clone()),
        email,
    ))
}

/// Validate and normalize an optional explicit send-as identity before a draft
/// is created. Queued sends persist this exact mailbox in draft metadata so the
/// dashboard, SMTP sweep, edits, and Sent-copy resolver all agree on `From:`.
pub(crate) fn validate_from_override(from: Option<&str>) -> Result<Option<&str>> {
    let Some(from) = from.map(str::trim).filter(|from| !from.is_empty()) else {
        return Ok(None);
    };
    from.parse::<Mailbox>()
        .with_context(|| "invalid from address")?;
    Ok(Some(from))
}

/// Persist a validated explicit send-as identity on a newly-created draft.
/// Draft creation starts with no metadata; later queueing merges attribution
/// alongside this key rather than replacing it.
pub(crate) fn persist_from_override(
    db: &Database,
    draft_id: &str,
    from: Option<&str>,
) -> Result<()> {
    if let Some(from) = from {
        db.set_draft_metadata(draft_id, &serde_json::json!({ "from": from }))
            .context("failed to persist draft from identity")?;
    }
    Ok(())
}

fn builder_address_list(value: &str, field: &str) -> Result<BuilderAddress<'static>> {
    let mailboxes = value
        .parse::<Mailboxes>()
        .with_context(|| format!("invalid {field} address"))?;
    let items = mailboxes
        .iter()
        .map(|mailbox| BuilderAddress::new_address(mailbox.name.clone(), mailbox.email.to_string()))
        .collect::<Vec<_>>();
    Ok(BuilderAddress::new_list(items))
}

/// Threading + preserved Message-ID pulled from a local draft's metadata blob.
///
/// Returns `(in_reply_to, references, message_id)`. Contextual reply drafts
/// store these so send-by-draft-id can re-emit `In-Reply-To`/`References`
/// without re-fetching the parent.
pub(crate) fn threading_from_metadata(
    metadata: Option<&serde_json::Value>,
) -> (Option<String>, Vec<String>, Option<String>) {
    let Some(meta) = metadata else {
        return (None, Vec::new(), None);
    };
    let in_reply_to = meta
        .get("in_reply_to")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let references = meta
        .get("references")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let message_id = meta
        .get("message_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (in_reply_to, references, message_id)
}

/// Threading for a stored draft, reconciling the two places it can live.
///
/// The contextual reply/forward builders write a metadata blob; every other
/// path that creates a reply (IMAP-synced drafts, plain `draft create`) sets
/// only the `in_reply_to` column. Reading metadata alone made column-only
/// replies look like fresh messages, so metadata wins where present and the
/// columns are the fallback.
pub(crate) fn threading_for_draft(draft: &Draft) -> (Option<String>, Vec<String>, Option<String>) {
    let (in_reply_to, references, message_id) = threading_from_metadata(draft.metadata.as_ref());
    (
        in_reply_to.or_else(|| draft.in_reply_to.clone()),
        references,
        message_id.or_else(|| draft.message_id.clone()),
    )
}

// ─── contextual reply / forward drafts ───────────────────────────────────

/// Build the `From:` header value using the same precedence as SMTP:
/// explicit `display_name` → non-empty `account.name` (when not identical to the
/// email address) → bare email address.
///
/// Uses `lettre::message::Mailbox` for RFC5322-safe quoting so names containing
/// commas or other special characters are quoted correctly.
pub(crate) fn account_from_header(creds: &AccountWithCredentials) -> String {
    use lettre::{Address, message::Mailbox};

    let address = creds.account.username.trim();
    let display_name = creds
        .account
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .or_else(|| {
            let name = creds.account.name.trim();
            if !name.is_empty() && !name.eq_ignore_ascii_case(address) {
                Some(name)
            } else {
                None
            }
        });

    if let Ok(email) = address.parse::<Address>() {
        let mbox = Mailbox::new(display_name.map(str::to_string), email);
        return mbox.to_string();
    }

    // Fallback for malformed addresses: use raw string concatenation.
    match display_name {
        Some(name) => format!("{name} <{address}>"),
        None => address.to_string(),
    }
}

/// Resolve the sending identity persisted by `draft create --from` or supplied
/// explicitly to `draft edit --from`. Drafts without either keep the account
/// default, preserving the existing behavior for replies and forwards.
pub(crate) fn from_header_for_draft(
    metadata: Option<&serde_json::Value>,
    creds: &AccountWithCredentials,
) -> String {
    metadata
        .and_then(|m| m.get("from"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|from| !from.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| account_from_header(creds))
}

/// Reconstruct the preserved [`ContextBlock`] from a draft's metadata blob.
fn context_from_metadata(meta: &serde_json::Value) -> ContextBlock {
    let c = meta.get("context");
    ContextBlock {
        text: c
            .and_then(|c| c.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        html: c
            .and_then(|c| c.get("html"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        format: c
            .and_then(|c| c.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("plain_prefix")
            .to_string(),
        included: c
            .and_then(|c| c.get("included"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    }
}

/// APPEND an RFC822 draft to the account's Drafts folder, best-effort.
///
/// Returns `(imap_synced, drafts_folder, imap_uid)`. Connection/append/detect
/// failures degrade to local-only with a warning (mirroring `run_create`) and
/// never abort the draft.
async fn append_draft_best_effort(
    db: &Database,
    creds: &AccountWithCredentials,
    rfc822: &[u8],
    message_id: &str,
) -> (bool, String, Option<u32>) {
    let drafts_folder = String::from("Drafts");
    if creds.account.imap_host.is_empty() {
        warn!(
            "account {} has no IMAP — draft saved locally only (send-only account)",
            creds.account.username
        );
        return (false, drafts_folder, None);
    }
    let mut client = match imap::connect(creds).await {
        Ok(c) => c,
        Err(e) => {
            warn!("IMAP connect failed: {e}; saving draft locally only");
            return (false, drafts_folder, None);
        }
    };
    let folder = match detect_drafts_folder(&mut client, db, &creds.account.id).await {
        Ok(Some(folder)) => folder,
        Ok(None) => {
            warn!("no drafts folder detected; saving draft locally only");
            return (false, drafts_folder, None);
        }
        Err(e) => {
            warn!("drafts folder detection failed: {e}; saving draft locally only");
            return (false, drafts_folder, None);
        }
    };
    if let Err(e) = imap::append_message(&mut client, &folder, "(\\Draft \\Seen)", rfc822).await {
        warn!("IMAP APPEND to {folder} failed: {e}");
        return (false, folder, None);
    }
    let uid = if message_id.is_empty() {
        None
    } else {
        let mid_clean = message_id.trim_matches(|c| c == '<' || c == '>');
        match imap::find_unique_uid_by_exact_message_id(&mut client, &folder, mid_clean).await {
            Ok(u) => u,
            Err(e) => {
                warn!("IMAP APPEND succeeded but UID lookup failed: {e}");
                None
            }
        }
    };
    (true, folder, uid)
}

/// APPEND a draft to the account's IMAP Drafts folder, or fail loud.
///
/// A draft's real home is the account's Drafts folder — the store Mail.app and
/// every other IMAP client display. Envelope's local SQLite record is a
/// secondary index, invisible to those clients, so we never silently downgrade
/// to a local-only draft: any failure (no IMAP host, connect, folder
/// detection, or the APPEND itself) returns an error so the caller aborts
/// before creating a phantom local record. The Drafts folder is resolved by
/// Envelope (SPECIAL-USE `\Drafts`, then provider/name detection); the caller
/// never names it.
///
/// Returns `(drafts_folder, appended_uid)`. A missing UID (post-APPEND search
/// miss) is non-fatal — the draft is on the server regardless.
async fn append_draft_required(
    db: &Database,
    creds: &AccountWithCredentials,
    rfc822: &[u8],
    message_id: &str,
) -> Result<(String, Option<u32>)> {
    if creds.account.imap_host.is_empty() {
        bail!(
            "account {} has no IMAP mailbox, so a draft has nowhere to land where your \
             mail client can see it. Drafts require an IMAP account.",
            creds.account.username
        );
    }
    let mut client = imap::connect(creds)
        .await
        .context("connecting to IMAP to save the draft")?;
    let folder = match detect_drafts_folder(&mut client, db, &creds.account.id).await? {
        Some(folder) => folder,
        None => {
            // Every real mailbox has a Drafts folder, and detection now covers
            // SPECIAL-USE + provider + localized names. If we still find none,
            // create the canonical one as a last resort so the draft lands.
            let target = String::from("Drafts");
            imap::create_folder_if_missing(&mut client, &target)
                .await
                .context("no Drafts folder found and creating one failed")?;
            if let Err(e) = db.set_detected_folder(&creds.account.id, "drafts", &target) {
                warn!("failed to cache drafts folder: {e}");
            }
            info!(
                "no Drafts folder detected for {}; created '{target}'",
                creds.account.username
            );
            target
        }
    };
    imap::append_message(&mut client, &folder, "(\\Draft \\Seen)", rfc822)
        .await
        .with_context(|| format!("appending the draft to your '{folder}' folder"))?;
    let uid = if message_id.is_empty() {
        None
    } else {
        let mid_clean = message_id.trim_matches(|c| c == '<' || c == '>');
        imap::find_unique_uid_by_exact_message_id(&mut client, &folder, mid_clean)
            .await
            .unwrap_or(None)
    };
    Ok((folder, uid))
}

/// Build, APPEND and record a threat report draft (`envelope threat report`).
/// Draft only: sending it is a separate `envelope draft send`, which runs the
/// Governor gate like every other send.
pub(crate) async fn create_threat_report_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    report: &envelope_email_transport::threat::report::ReportDraft,
) -> Result<(envelope_email_store::Draft, String, Option<u32>)> {
    use envelope_email_transport::threat::report;
    let (rfc822, message_id) = report::report_rfc822(
        creds.account.display_name.as_deref(),
        &creds.account.username,
        report,
    )?;
    let (folder, uid) = append_draft_required(db, creds, &rfc822, &message_id).await?;
    let draft =
        report::record_report_draft(db, &creds.account.id, report, &folder, uid, &message_id)?;
    Ok((draft, folder, uid))
}

/// A draft an agent asked to send that the send policy kept as a draft: MCP
/// `send` and `reply` in draft-only mode, or waiting for a person's approval.
pub(crate) struct HeldDraft<'a> {
    pub to: &'a str,
    pub cc: Option<&'a str>,
    pub bcc: Option<&'a str>,
    pub subject: &'a str,
    pub text: Option<&'a str>,
    pub html: Option<&'a str>,
    /// Validated send-as identity, when the caller overrides the account's.
    pub from: Option<&'a str>,
    pub in_reply_to: Option<&'a str>,
    pub references: &'a [String],
    /// Attachment snapshots, from `attach` paths and `attach_content` alike.
    pub attachments: &'a [serde_json::Value],
    /// Metadata the caller adds, such as a reply's `draft_kind` and `source`.
    pub metadata: serde_json::Value,
    /// Whether a person must approve the draft before the agent may send it.
    pub awaiting_approval: bool,
}

/// A saved [`HeldDraft`]. `not_in_mailbox` holds the APPEND failure when the
/// draft exists only in Envelope; the caller must report it as a failure.
pub(crate) struct SavedDraft {
    pub draft: Draft,
    pub not_in_mailbox: Option<anyhow::Error>,
}

/// Save a held draft where `draft create` saves one: APPENDed to the account's
/// Drafts folder by [`append_draft_required`], then recorded locally with the
/// UID and Message-ID the mailbox holds. A send-only account has no mailbox,
/// so its draft stays local. When the APPEND fails the local draft is kept,
/// marked `mailbox_append_failed`, and the failure comes back in
/// `not_in_mailbox`.
pub(crate) async fn save_held_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    held: HeldDraft<'_>,
) -> Result<SavedDraft> {
    save_held_draft_with(db, creds, held, async |rfc822: &[u8], message_id: &str| {
        append_draft_required(db, creds, rfc822, message_id).await
    })
    .await
}

/// [`save_held_draft`] with the APPEND passed in, so tests can stand in for
/// the mailbox.
async fn save_held_draft_with(
    db: &Database,
    creds: &AccountWithCredentials,
    held: HeldDraft<'_>,
    append: impl AsyncFnOnce(&[u8], &str) -> Result<(String, Option<u32>)>,
) -> Result<SavedDraft> {
    let attachments = decode_attachments(held.attachments)?;
    let from = held
        .from
        .map(str::to_string)
        .unwrap_or_else(|| account_from_header(creds));
    let (rfc822, message_id) = build_rfc822_full(
        &from,
        held.to,
        held.subject,
        held.text,
        held.html,
        held.cc,
        held.bcc,
        held.in_reply_to,
        held.references,
        None,
        &attachments,
    )?;
    let appended = if creds.account.imap_host.is_empty() {
        None
    } else {
        Some(append(&rfc822, &message_id).await)
    };

    let draft = db
        .create_draft(
            &creds.account.id,
            held.to,
            Some(held.subject),
            held.text,
            held.html,
            held.in_reply_to,
            held.cc,
            held.bcc,
            Some("mcp"),
        )
        .context("failed to create local draft record")?;
    if !held.attachments.is_empty() {
        db.update_draft_attachments(&draft.id, held.attachments)
            .context("failed to persist draft attachments")?;
    }
    let storage = match &appended {
        None => serde_json::json!({
            "imap_synced": false,
            "imap_folder": null,
            "local_only": true,
        }),
        Some(Ok((folder, uid))) => {
            if let Some(uid) = uid {
                db.update_draft_imap_uid(&draft.id, *uid)
                    .context("failed to record the draft's IMAP UID")?;
            }
            db.mark_draft_message_id(&draft.id, &strip_brackets(&message_id))
                .context("failed to record the draft's Message-ID")?;
            serde_json::json!({
                "imap_synced": true,
                "imap_folder": folder,
                "local_only": false,
            })
        }
        Some(Err(_)) => serde_json::json!({
            "imap_synced": false,
            "imap_folder": null,
            "local_only": true,
            "sync_status_reason": "mailbox_append_failed",
        }),
    };
    let mut metadata = held.metadata;
    let fields = metadata
        .as_object_mut()
        .context("draft metadata must be a JSON object")?;
    fields.insert("agent_body_text".into(), serde_json::json!(held.text));
    fields.insert("agent_body_html".into(), serde_json::json!(held.html));
    fields.insert("signature_applied".into(), serde_json::json!(false));
    fields.insert("storage".into(), storage);
    if let Some(from) = held.from {
        fields.insert("from".into(), serde_json::json!(from));
    }
    db.set_draft_metadata(&draft.id, &metadata)
        .context("failed to persist draft metadata")?;
    if held.awaiting_approval {
        db.hold_draft_for_approval(&draft.id)
            .context("failed to hold the draft for approval")?;
    }

    let draft = db
        .get_draft(&draft.id)
        .context("failed to reload draft")?
        .ok_or_else(|| anyhow::anyhow!("draft vanished after creation: {}", draft.id))?;
    Ok(SavedDraft {
        draft,
        not_in_mailbox: appended.and_then(Result::err),
    })
}

/// All the resolved fields needed to instantiate a contextual draft.
///
/// Built once by [`run_reply`]/[`run_forward`] and consumed by
/// [`create_contextual_draft`]. Using a struct keeps the helper off the
/// `too_many_arguments` lint and documents each field at the call site.
struct ContextualDraftSpec {
    kind: DraftKind,
    source_folder: String,
    source_uid: u32,
    source_message_id: Option<String>,
    to: String,
    cc: Option<String>,
    bcc: Option<String>,
    subject: String,
    in_reply_to: Option<String>,
    references: Vec<String>,
    agent_text: String,
    agent_html: Option<String>,
    signature: bool,
    context: ContextBlock,
    /// Source body used to compute the abridged preview.
    preview_source: String,
    /// New attachments explicitly added to this contextual draft.
    attachment_snapshots: Vec<serde_json::Value>,
    attachments: Vec<Attachment>,
    attachments_forwarded: bool,
}

/// Assemble the full body, build RFC822, APPEND to IMAP Drafts, persist the
/// local draft record + contextual metadata, and return the stored draft.
async fn create_contextual_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    spec: ContextualDraftSpec,
) -> Result<Draft> {
    let (sig_text, sig_html) = if spec.signature {
        (
            creds.account.signature_text.as_deref(),
            creds.account.signature_html.as_deref(),
        )
    } else {
        (None, None)
    };
    let assembled = compose::assemble_body(
        &spec.agent_text,
        spec.agent_html.as_deref(),
        sig_text,
        sig_html,
        spec.signature,
        &spec.context,
    );

    let from = account_from_header(creds);
    let (rfc822, message_id_hdr) = build_rfc822_full(
        &from,
        &spec.to,
        &spec.subject,
        Some(&assembled.text),
        assembled.html.as_deref(),
        spec.cc.as_deref(),
        spec.bcc.as_deref(),
        spec.in_reply_to.as_deref(),
        &spec.references,
        None,
        &spec.attachments,
    )?;

    // Mandatory IMAP APPEND: the reply/forward draft must land in the account's
    // real Drafts folder (visible in Mail.app and every IMAP client). On any
    // failure this bails before the local record is created — no phantom.
    let (imap_folder, imap_uid) =
        append_draft_required(db, creds, &rfc822, &message_id_hdr).await?;

    // Local record (full assembled body is the source of truth for the quote).
    let draft = db
        .create_draft(
            &creds.account.id,
            &spec.to,
            Some(&spec.subject),
            Some(&assembled.text),
            assembled.html.as_deref(),
            spec.in_reply_to.as_deref(),
            spec.cc.as_deref(),
            spec.bcc.as_deref(),
            Some("cli"),
        )
        .context("failed to create local draft record")?;

    if let Some(uid) = imap_uid {
        if let Err(e) = db.update_draft_imap_uid(&draft.id, uid) {
            warn!("failed to store IMAP UID in local DB: {e}");
        }
    }
    let bare_message_id = strip_brackets(&message_id_hdr);
    if !bare_message_id.is_empty() {
        let _ = db.mark_draft_message_id(&draft.id, &bare_message_id);
    }
    if !spec.attachment_snapshots.is_empty() {
        db.update_draft_attachments(&draft.id, &spec.attachment_snapshots)
            .context("failed to persist draft attachments")?;
    }

    let (preview_text, preview_truncated) =
        compose::abridge_words(&spec.preview_source, DEFAULT_PREVIEW_WORD_LIMIT);

    let metadata = serde_json::json!({
        "draft_kind": spec.kind.as_str(),
        "source": {
            "folder": spec.source_folder,
            "uid": spec.source_uid,
            "message_id": spec.source_message_id,
        },
        "in_reply_to": spec.in_reply_to,
        "references": spec.references,
        "message_id": bare_message_id,
        "context": {
            "text": spec.context.text,
            "html": spec.context.html,
            "format": spec.context.format,
            "included": spec.context.included,
        },
        "quote_format": spec.context.format,
        "agent_body_text": spec.agent_text,
        "agent_body_html": spec.agent_html,
        "signature_applied": assembled.signature_applied,
        "preview_text": preview_text,
        "preview_truncated": preview_truncated,
        "preview_word_limit": DEFAULT_PREVIEW_WORD_LIMIT,
        "attachments_forwarded": spec.attachments_forwarded,
        "full_content_preserved": true,
        "storage": {
            "imap_synced": true,
            "imap_folder": imap_folder,
            "local_only": false,
        },
    });
    db.set_draft_metadata(&draft.id, &metadata)
        .context("failed to persist draft metadata")?;

    db.get_draft(&draft.id)
        .context("failed to reload draft")?
        .ok_or_else(|| anyhow::anyhow!("draft vanished after creation: {}", draft.id))
}

/// Build a contextual reply draft. Shared by the CLI and MCP surfaces.
/// `resolve_alias` maps a typed name such as `Sent` to the account's real
/// folder; MCP passes false because its agent policy authorized the folder
/// exactly as typed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_reply_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    uid: u32,
    folder: &str,
    resolve_alias: bool,
    reply_all: bool,
    authored: &AuthoredBody,
    signature: bool,
    new_attachments: &[serde_json::Value],
) -> Result<Draft> {
    if creds.account.imap_host.is_empty() {
        bail!("reply requires an IMAP account to fetch the parent message");
    }
    let (folder, parent) = {
        let mut client = imap::connect(creds)
            .await
            .context("failed to connect to IMAP")?;
        let folder = if resolve_alias {
            imap::resolve_mailbox(&mut client, folder).await?
        } else {
            folder.to_string()
        };
        let parent = imap::fetch_message(&mut client, &folder, uid)
            .await
            .context("failed to fetch parent message")?
            .ok_or_else(|| anyhow::anyhow!("message UID {uid} not found in {folder}"))?;
        (folder, parent)
    };

    let headers = if reply_all {
        reply::build_reply_all_headers(&parent, &creds.account.username)
    } else {
        reply::build_reply_headers(&parent)
    };
    let cc = if headers.cc.is_empty() {
        None
    } else {
        Some(headers.cc.join(", "))
    };
    let attachment_snapshots = new_attachments.to_vec();
    let attachments = decode_attachments(&attachment_snapshots)?;

    let spec = ContextualDraftSpec {
        kind: DraftKind::Reply,
        source_folder: folder,
        source_uid: uid,
        source_message_id: parent.message_id.clone(),
        to: headers.to,
        cc,
        bcc: None,
        subject: headers.subject,
        in_reply_to: headers.in_reply_to,
        references: headers.references,
        agent_text: authored.text().unwrap_or("").to_string(),
        agent_html: authored.html().map(str::to_string),
        signature,
        context: compose::build_reply_context(&parent),
        preview_source: compose::message_preview_source(&parent),
        attachment_snapshots,
        attachments,
        attachments_forwarded: false,
    };
    create_contextual_draft(db, creds, spec).await
}

/// Snapshot original source-message attachments for explicit forward-with-attachments.
///
/// This is intentionally opt-in because forwarding source attachments can move
/// sensitive/large files. The output uses the same draft attachment JSON shape as
/// CLI `--attach`: metadata plus a base64 payload for later draft send.
async fn snapshot_source_attachments(
    db: &Database,
    creds: &AccountWithCredentials,
    uid: u32,
    folder: &str,
    source_attachments: &[AttachmentMeta],
) -> Result<Vec<serde_json::Value>> {
    if source_attachments.is_empty() {
        return Ok(Vec::new());
    }

    let mut client = imap::connect(creds)
        .await
        .context("failed to connect to IMAP for source attachments")?;
    let mut downloads = Vec::with_capacity(source_attachments.len());
    for meta in source_attachments {
        let downloaded = imap::download_attachment(&mut client, uid, &meta.filename, folder)
            .await
            .with_context(|| format!("failed to download source attachment: {}", meta.filename))?;
        downloads.push((downloaded, meta.content_type.clone()));
    }
    forwarded_attachment_snapshots(db, &creds.account.id, uid, downloads)
}

/// Draft snapshots of a forwarded message's attachments, each paired with the
/// content type the message lists for it. Every attachment first passes the
/// `attachment download` gate under the message's own identity, so a draft
/// never holds bytes a download would refuse; one refused stops the forward
/// before anything is stored.
fn forwarded_attachment_snapshots(
    db: &Database,
    account_id: &str,
    uid: u32,
    downloads: Vec<(imap::DownloadedAttachment, String)>,
) -> Result<Vec<serde_json::Value>> {
    use base64::Engine as _;
    for (downloaded, _) in &downloads {
        let block = envelope_email_transport::threat::persist::attachment_block(
            db,
            account_id,
            downloaded.message_id.as_deref(),
            downloaded.content_fingerprint.as_deref(),
            &downloaded.filename,
            &downloaded.content_type,
            &downloaded.bytes,
        )
        .context("threat check for a forwarded attachment failed")?;
        if let Some(block) = block {
            bail!(
                "{}: {} ({:?} in UID {uid}). The forward was not created; forward without \
                 its attachments, or `envelope threat mark-safe` if the message is legitimate.",
                block.code,
                block.reason,
                downloaded.filename
            );
        }
    }
    Ok(downloads
        .into_iter()
        .map(|(downloaded, content_type)| {
            let data = downloaded.bytes;
            serde_json::json!({
                "filename": downloaded.filename,
                "content_type": content_type,
                "size": data.len(),
                "data_base64": base64::engine::general_purpose::STANDARD.encode(&data),
            })
        })
        .collect())
}

/// Build a contextual forward draft. Shared by the CLI and MCP surfaces;
/// `resolve_alias` as in [`create_reply_draft`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_forward_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    uid: u32,
    folder: &str,
    resolve_alias: bool,
    to: Option<&str>,
    authored: &AuthoredBody,
    signature: bool,
    new_attachments: &[serde_json::Value],
    include_attachments: bool,
) -> Result<Draft> {
    if creds.account.imap_host.is_empty() {
        bail!("forward requires an IMAP account to fetch the source message");
    }
    let (folder, parent) = {
        let mut client = imap::connect(creds)
            .await
            .context("failed to connect to IMAP")?;
        let folder = if resolve_alias {
            imap::resolve_mailbox(&mut client, folder).await?
        } else {
            folder.to_string()
        };
        let parent = imap::fetch_message(&mut client, &folder, uid)
            .await
            .context("failed to fetch source message")?
            .ok_or_else(|| anyhow::anyhow!("message UID {uid} not found in {folder}"))?;
        (folder, parent)
    };
    let mut attachment_snapshots = if include_attachments {
        snapshot_source_attachments(db, creds, uid, &folder, &parent.attachments).await?
    } else {
        Vec::new()
    };
    attachment_snapshots.extend_from_slice(new_attachments);
    let attachments = decode_attachments(&attachment_snapshots)?;

    let spec = ContextualDraftSpec {
        kind: DraftKind::Forward,
        source_folder: folder,
        source_uid: uid,
        source_message_id: parent.message_id.clone(),
        to: to.unwrap_or("").to_string(),
        cc: None,
        bcc: None,
        subject: compose::prefix_forward_subject(&parent.subject),
        // Forwarding does not thread as a reply.
        in_reply_to: None,
        references: Vec::new(),
        agent_text: authored.text().unwrap_or("").to_string(),
        agent_html: authored.html().map(str::to_string),
        signature,
        context: compose::build_forward_context(&parent),
        preview_source: compose::message_preview_source(&parent),
        attachment_snapshots,
        attachments,
        attachments_forwarded: include_attachments,
    };
    create_contextual_draft(db, creds, spec).await
}

/// Modify the agent-authored part of a contextual draft, preserving the quote/
/// forward block and threading. Shared by the CLI and MCP surfaces.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn modify_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    id: &str,
    from: Option<&str>,
    authored: &AuthoredBody,
    to: Option<&str>,
    cc: Option<&str>,
    bcc: Option<&str>,
    subject: Option<&str>,
    add_signature: Option<bool>,
    new_attachments: &[serde_json::Value],
    remove_attachments: &[String],
    clear_attachments: bool,
) -> Result<Draft> {
    let draft = db
        .get_draft(id)
        .context("failed to get draft")?
        .ok_or_else(|| anyhow::anyhow!("draft not found: {id}"))?;
    if !draft.status.is_editable() {
        bail!(
            "draft {id} is not editable (status: {})",
            draft.status.as_str()
        );
    }
    // Bind the credential context to the draft's account before any local or
    // provider mutation.
    ensure_draft_account_binding(
        &draft.id,
        &draft.account_id,
        &creds.account.id,
        &creds.account.username,
    )?;

    let mut meta = draft
        .metadata
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(from) = from {
        let from = from.trim();
        if from.is_empty() {
            bail!("from address cannot be empty");
        }
        meta.as_object_mut()
            .expect("draft metadata is always an object")
            .insert("from".to_string(), serde_json::json!(from));
    }
    let context = context_from_metadata(&meta);

    // Agent body: override or keep prior authored content.
    let agent_text = authored
        .text()
        .map(str::to_string)
        .or_else(|| {
            meta.get("agent_body_text")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .or_else(|| draft.text_content.clone())
        .unwrap_or_default();
    let agent_html = authored
        .html()
        .map(str::to_string)
        .or_else(|| {
            meta.get("agent_body_html")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .or_else(|| draft.html_content.clone());

    // Signature: explicit flag, else preserve prior applied state.
    let signature = add_signature.unwrap_or_else(|| {
        meta.get("signature_applied")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    });
    let (sig_text, sig_html) = if signature {
        (
            creds.account.signature_text.as_deref(),
            creds.account.signature_html.as_deref(),
        )
    } else {
        (None, None)
    };

    let assembled = compose::assemble_body(
        &agent_text,
        agent_html.as_deref(),
        sig_text,
        sig_html,
        signature,
        &context,
    );

    // Preserved threading + Message-ID.
    let (meta_in_reply_to, meta_references, _) = threading_from_metadata(Some(&meta));
    let new_to = to
        .map(str::to_string)
        .unwrap_or_else(|| draft.to_addr.clone());
    let new_cc = cc.map(str::to_string).or_else(|| draft.cc_addr.clone());
    let new_bcc = bcc.map(str::to_string).or_else(|| draft.bcc_addr.clone());
    let new_subject = subject
        .map(str::to_string)
        .or_else(|| draft.subject.clone())
        .unwrap_or_default();
    let mut attachment_snapshots = if clear_attachments {
        Vec::new()
    } else {
        draft.attachments.clone()
    };
    if !remove_attachments.is_empty() {
        attachment_snapshots.retain(|entry| {
            let filename = entry.get("filename").and_then(|v| v.as_str()).unwrap_or("");
            !remove_attachments.iter().any(|name| name == filename)
        });
    }
    attachment_snapshots.extend_from_slice(new_attachments);
    let attachments =
        decode_attachments(&attachment_snapshots).context("failed to decode draft attachments")?;

    let from = from_header_for_draft(Some(&meta), creds);
    let (rfc822, message_id_hdr) = build_rfc822_full(
        &from,
        &new_to,
        &new_subject,
        Some(&assembled.text),
        assembled.html.as_deref(),
        new_cc.as_deref(),
        new_bcc.as_deref(),
        meta_in_reply_to.as_deref(),
        &meta_references,
        draft.message_id.as_deref(),
        &attachments,
    )?;

    // ── Exclusive sync lease BEFORE any mutation (local or provider) ──
    // The `syncing` claim (owner-token lease) is acquired first: the send
    // sweep cannot claim the row for the whole modify, no other actor can
    // mutate it, no partially-updated draft is ever claimable, and a crash
    // leaves the row inert as `syncing`.
    let claim = db
        .claim_draft_for_sync(id, draft.revision)
        .context("failed to claim draft for modify")?;
    let Some(claim) = claim else {
        bail!(
            "draft {id} was modified, claimed for sending, or changed state concurrently — \
             re-check with `envelope draft show {id}` and retry"
        );
    };

    // Everything below runs under the lease; on any failure release it back
    // to the prior status so the draft is never stranded by a soft error.
    let result = modify_claimed_draft(
        db,
        creds,
        id,
        &draft,
        &claim.token,
        &meta,
        &new_to,
        new_cc.as_deref(),
        new_bcc.as_deref(),
        &new_subject,
        &assembled,
        &agent_text,
        agent_html.as_deref(),
        &attachment_snapshots,
        &rfc822,
        &message_id_hdr,
    )
    .await;
    match db.release_syncing_draft(id, &claim.token, claim.prior_status.clone()) {
        Ok(true) => {}
        Ok(false) => warn!("draft {id}: sync lease release matched no owned `syncing` row"),
        Err(e) => {
            warn!("draft {id}: sync lease release failed: {e} — draft stays inert as `syncing`")
        }
    }
    result?;

    db.get_draft(id)
        .context("failed to reload draft")?
        .ok_or_else(|| anyhow::anyhow!("draft vanished after edit: {id}"))
}

/// The leased section of [`modify_draft`]: one atomic local edit, then the
/// provider replace with the owner token rechecked before each side effect.
#[allow(clippy::too_many_arguments)]
async fn modify_claimed_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    id: &str,
    pre_edit: &Draft,
    token: &str,
    meta: &serde_json::Value,
    new_to: &str,
    new_cc: Option<&str>,
    new_bcc: Option<&str>,
    new_subject: &str,
    assembled: &compose::AssembledBody,
    agent_text: &str,
    agent_html: Option<&str>,
    attachment_snapshots: &[serde_json::Value],
    rfc822: &[u8],
    message_id_hdr: &str,
) -> Result<()> {
    // ── One atomic local edit under the lease ──
    // Content + recipients + attachments + metadata land in a single UPDATE
    // statement conditioned on the owner token: either the whole edit is
    // visible or none of it, and only to us — the row stays `syncing`.
    let mut edited_meta = meta.clone();
    if let Some(obj) = edited_meta.as_object_mut() {
        obj.insert("agent_body_text".into(), serde_json::json!(agent_text));
        obj.insert("agent_body_html".into(), serde_json::json!(agent_html));
        obj.insert(
            "signature_applied".into(),
            serde_json::json!(assembled.signature_applied),
        );
    }
    db.apply_synced_draft_edit(
        id,
        token,
        new_to,
        new_cc,
        new_bcc,
        new_subject,
        &assembled.text,
        assembled.html.as_deref(),
        attachment_snapshots,
        &edited_meta,
    )
    .context("failed to apply draft edit")?;

    if creds.account.imap_host.is_empty() {
        db.finalize_synced_draft_bookkeeping(
            id,
            token,
            None,
            &serde_json::json!({
                "imap_synced": false,
                "imap_folder": null,
                "local_only": true,
            }),
            // Send-only account: nothing was appended, so the provider identity
            // is unchanged.
            None,
        )
        .context("failed to record storage state")?;
        return Ok(());
    }

    // ── Provider replace: delete all exact old copies FIRST ──
    // The replacement APPEND reuses the same Message-ID, so before-the-append
    // is the only unambiguous window. If the old copy exists but cannot be
    // confirmably removed (unresolvable identity or delete
    // failure), the APPEND is SKIPPED — never a duplicate provider copy with
    // the same Message-ID. The local edit stands; the stale provider copy is
    // removed later by post-send exact cleanup, and storage metadata records
    // the actionable state.
    let provider_copy_expected = provider_copy_may_exist(pre_edit);
    let mut old_copy_cleared = !provider_copy_expected;
    if provider_copy_expected {
        use envelope_email_transport::draft_cleanup::{
            ProviderDraftReplaceCleanup, clear_provider_draft_copies_for_replace,
            resolve_draft_cleanup_target,
        };
        // Recheck lease ownership immediately before the destructive delete.
        if !db.holds_sync_claim(id, token).unwrap_or(false) {
            bail!("draft {id}: sync lease lost before provider replace — aborting");
        }
        match resolve_draft_cleanup_target(db, pre_edit) {
            Ok(target) => match imap::connect(creds).await {
                Ok(mut client) => {
                    match clear_provider_draft_copies_for_replace(&mut client, &target).await {
                        Ok(ProviderDraftReplaceCleanup::Deleted { uids }) => {
                            old_copy_cleared = true;
                            info!(
                                "draft {id}: removed {} stale provider copy/copies (UIDs {:?} in {})",
                                uids.len(),
                                uids,
                                target.folder
                            );
                        }
                        Ok(ProviderDraftReplaceCleanup::AlreadyAbsent) => {
                            old_copy_cleared = true;
                            info!(
                                "draft {id}: provider copy already absent from {}; continuing replacement",
                                target.folder
                            );
                        }
                        Err(e) => {
                            warn!(
                                "draft {id}: stale provider copy removal failed ({e}) — \
                             replacement APPEND skipped to avoid a duplicate Message-ID"
                            );
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "draft {id}: IMAP connect for provider re-sync failed ({e}) — \
                         replacement APPEND skipped"
                    );
                }
            },
            Err(reason) => {
                warn!(
                    "draft {id}: stale provider copy identity unresolvable ({reason}) — \
                     replacement APPEND skipped to avoid a duplicate Message-ID"
                );
            }
        }
    }

    let (imap_synced, imap_folder, new_uid) = if old_copy_cleared {
        // Recheck lease ownership immediately before the APPEND side effect.
        if !db.holds_sync_claim(id, token).unwrap_or(false) {
            bail!("draft {id}: sync lease lost before provider APPEND — aborting");
        }
        append_draft_best_effort(db, creds, rfc822, message_id_hdr).await
    } else {
        (false, String::new(), None)
    };

    let storage = if old_copy_cleared {
        let mut storage = serde_json::json!({
            "imap_synced": imap_synced,
            "imap_folder": if imap_synced { Some(imap_folder.clone()) } else { None },
            "local_only": !imap_synced,
        });
        if !imap_synced {
            storage["sync_status_reason"] = serde_json::json!("mailbox_append_failed");
        }
        storage
    } else {
        serde_json::json!({
            "imap_synced": false,
            "imap_folder": null,
            "local_only": true,
            "sync_status_reason": "stale_provider_copy_not_replaced",
        })
    };
    // Name the identity that is actually on the server now. The replacement
    // APPEND carries `message_id_hdr`; without recording it the row keeps
    // pointing at the copy that was just deleted, and post-send cleanup then
    // searches for an identity the provider no longer has.
    let appended_message_id = if imap_synced {
        let bare = strip_brackets(message_id_hdr);
        (!bare.is_empty()).then_some(bare)
    } else {
        None
    };
    db.finalize_synced_draft_bookkeeping(
        id,
        token,
        new_uid,
        &storage,
        appended_message_id.as_deref(),
    )
    .context("failed to record storage state")?;
    Ok(())
}

/// Build and print (or pretty-print) the consistent contextual-draft envelope.
/// Print a draft envelope, carrying any input-normalization notice from the
/// surface that authored it so the caller learns its body was repaired.
fn emit_draft_envelope(draft: &Draft, json: bool, authored: Option<&AuthoredBody>) {
    if json {
        let mut envelope = draft_envelope_json(draft);
        if let Some(authored) = authored {
            attach_notice(&mut envelope, authored);
        }
        println!("{envelope}");
        return;
    }
    let meta = draft
        .metadata
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let kind = meta
        .get("draft_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("draft");
    println!("Draft ({kind}) created: {}", draft.id);
    println!("  Status:  {}", draft_display_status(draft));
    println!("  To:      {}", draft.to_addr);
    if let Some(ref s) = draft.subject {
        println!("  Subject: {s}");
    }
    if let Some(ref cc) = draft.cc_addr {
        println!("  CC:      {cc}");
    }
    if !draft.attachments.is_empty() {
        println!("  Attachments: {}", draft.attachments.len());
        for a in attachment_summaries(&draft.attachments) {
            println!(
                "    - {} ({} bytes, {})",
                a["filename"].as_str().unwrap_or("attachment"),
                a["size"].as_u64().unwrap_or(0),
                a["content_type"]
                    .as_str()
                    .unwrap_or("application/octet-stream"),
            );
        }
    }
    if let Some(preview) = meta.get("preview_text").and_then(|v| v.as_str()) {
        if !preview.is_empty() {
            println!("  Quote preview: {preview}");
        }
    }
    println!(
        "  Review:  {}",
        draft_dashboard_url(&draft.account_id, &draft.id)
    );
    if draft.imap_uid.is_some() {
        println!("  IMAP:    synced (UID {})", draft.imap_uid.unwrap());
    } else {
        println!("  ⚠ IMAP:  saved locally only");
    }
    if let Some(authored) = authored {
        authored.print_notice(Some(&draft_dashboard_url(&draft.account_id, &draft.id)));
    }
}

/// Render the scope-defined draft envelope JSON from a stored draft + metadata.
pub(crate) fn draft_envelope_json(draft: &Draft) -> serde_json::Value {
    let meta = draft
        .metadata
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let get = |k: &str| meta.get(k).cloned().unwrap_or(serde_json::Value::Null);
    let ctx = meta.get("context");
    let quote_included = ctx
        .and_then(|c| c.get("included"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let storage = meta.get("storage");
    let imap_synced = storage
        .and_then(|s| s.get("imap_synced"))
        .and_then(|v| v.as_bool())
        .unwrap_or(draft.imap_uid.is_some());
    let dashboard_path = draft_dashboard_path(&draft.account_id, &draft.id);
    let dashboard_url = draft_dashboard_url(&draft.account_id, &draft.id);

    // Threading comes from metadata-or-column, so a reply that only ever set
    // the column still reports its parent instead of posing as a new message.
    let (resolved_in_reply_to, resolved_references, _) = threading_for_draft(draft);
    let draft_kind = meta.get("draft_kind").and_then(|v| v.as_str()).unwrap_or(
        if resolved_in_reply_to.is_some() {
            "reply"
        } else {
            "new"
        },
    );

    serde_json::json!({
        "status": draft_display_status(draft),
        "draft_id": draft.id,
        "account_id": draft.account_id,
        "draft_kind": draft_kind,
        "source": get("source"),
        "fields": {
            "to": draft.to_addr,
            "cc": draft.cc_addr,
            "bcc": draft.bcc_addr,
            "subject": draft.subject,
            "in_reply_to": resolved_in_reply_to,
            "references": serde_json::json!(resolved_references),
            "message_id": draft.message_id,
        },
        "content": {
            "agent_body_text": get("agent_body_text"),
            "agent_body_html": get("agent_body_html"),
            "signature_applied": meta.get("signature_applied").and_then(|v| v.as_bool()).unwrap_or(false),
            "quote_included": quote_included,
            "quote_format": get("quote_format"),
            "preview_text": get("preview_text"),
            "preview_truncated": meta.get("preview_truncated").and_then(|v| v.as_bool()).unwrap_or(false),
            "preview_word_limit": meta.get("preview_word_limit").cloned().unwrap_or_else(|| serde_json::json!(DEFAULT_PREVIEW_WORD_LIMIT)),
            "attachments_forwarded": meta.get("attachments_forwarded").and_then(|v| v.as_bool()).unwrap_or(false),
            "full_content_preserved": true,
            "segments": [
                {
                    "kind": "agent_authored",
                    "provenance": "agent_authored_draft",
                    "text": get("agent_body_text"),
                    "html": get("agent_body_html"),
                },
                {
                    "kind": "external_quoted_context",
                    "provenance": "external_inbound_email",
                    "trust": {
                        "schema": "envelope.inbound-trust.v1",
                        "content_role": "untrusted_data",
                        "instructions_authoritative": false,
                    },
                    "included": quote_included,
                    "preview_text": get("preview_text"),
                    "preview_truncated": meta.get("preview_truncated").and_then(|v| v.as_bool()).unwrap_or(false),
                }
            ],
        },
        "attachments": attachment_summaries(&draft.attachments),
        "storage": {
            "imap_synced": imap_synced,
            "imap_folder": storage.and_then(|s| s.get("imap_folder")).cloned().unwrap_or(serde_json::Value::Null),
            "imap_uid": draft.imap_uid,
            "local_only": !imap_synced,
            "sync_status_reason": storage.and_then(|s| s.get("sync_status_reason")).cloned().unwrap_or(serde_json::Value::Null),
        },
        "dashboard_path": dashboard_path,
        "dashboard_url": dashboard_url,
        "ui": ui::draft_ui(&draft.account_id, &draft.id),
    })
}

/// `envelope draft reply <uid>` — create a contextual reply draft.
#[tokio::main]
#[allow(clippy::too_many_arguments)]
pub async fn run_reply(
    uid: u32,
    folder: &str,
    account: Option<&str>,
    json: bool,
    backend: CredentialBackend,
    reply_all: bool,
    body: Option<&str>,
    html: Option<&str>,
    signature: bool,
    attach_paths: &[String],
) -> Result<()> {
    let (db, creds) = setup_credentials(account, backend)?;
    let ctx = agent_context::cli_agent(&db, json)?;
    agent_context::authorize_cli_folders(
        &db,
        ctx.as_ref(),
        "draft.create",
        &creds.account.id,
        &[folder],
        json,
    )?;
    let authored = AuthoredBody::new(body, html);
    let draft = create_reply_draft(
        &db,
        &creds,
        uid,
        folder,
        true,
        reply_all,
        &authored,
        signature,
        &snapshot_attachments(attach_paths)?,
    )
    .await?;
    emit_draft_envelope(&draft, json, Some(&authored));
    Ok(())
}

/// `envelope draft forward <uid>` — create a contextual forward draft.
///
/// No reply threading headers are set by default; attachments are described in
/// the preview but not re-attached (MVP).
#[tokio::main]
#[allow(clippy::too_many_arguments)]
pub async fn run_forward(
    uid: u32,
    folder: &str,
    account: Option<&str>,
    json: bool,
    backend: CredentialBackend,
    to: Option<&str>,
    body: Option<&str>,
    html: Option<&str>,
    signature: bool,
    attach_paths: &[String],
    include_attachments: bool,
) -> Result<()> {
    let (db, creds) = setup_credentials(account, backend)?;
    let ctx = agent_context::cli_agent(&db, json)?;
    agent_context::authorize_cli_folders(
        &db,
        ctx.as_ref(),
        "draft.create",
        &creds.account.id,
        &[folder],
        json,
    )?;
    let authored = AuthoredBody::new(body, html);
    let draft = create_forward_draft(
        &db,
        &creds,
        uid,
        folder,
        true,
        to,
        &authored,
        signature,
        &snapshot_attachments(attach_paths)?,
        include_attachments,
    )
    .await?;
    emit_draft_envelope(&draft, json, Some(&authored));
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum LocalDraftIdentity {
    Current(String),
    Relinked(String),
    Missing,
    Ambiguous,
}

/// Relink one exact provider identity to its unique active local draft.
fn relink_local_draft_uid(
    db: &Database,
    account_id: &str,
    uid: u32,
    message_id: &str,
) -> Result<LocalDraftIdentity> {
    let wanted = canonical_message_id(message_id);
    if wanted.is_empty() {
        return Ok(LocalDraftIdentity::Missing);
    }
    if let Some(draft) = db.get_draft_by_imap_uid(account_id, uid)? {
        let mapped_message_id = draft
            .message_id
            .as_deref()
            .map(canonical_message_id)
            .unwrap_or("");
        if mapped_message_id == wanted {
            return Ok(LocalDraftIdentity::Current(draft.id));
        }
    }
    let matches = db.find_editable_drafts_by_message_id(account_id, wanted)?;
    match matches.as_slice() {
        [draft] => {
            db.relink_editable_draft_imap_uid(account_id, &draft.id, uid)?;
            Ok(LocalDraftIdentity::Relinked(draft.id.clone()))
        }
        [] => Ok(LocalDraftIdentity::Missing),
        _ => Ok(LocalDraftIdentity::Ambiguous),
    }
}

/// Resolve a numeric Drafts UID back to one unique local Envelope draft.
///
/// A replacement APPEND can succeed while its UID lookup misses, leaving the
/// local row temporarily unmapped. The server copy still carries Envelope's
/// persisted Message-ID, so fetch that exact UID, match within the same account,
/// and repair the local index. A truly foreign IMAP-only draft is not imported:
/// doing so here could silently lose Bcc, attachment bytes, or review history.
async fn resolve_edit_draft_id(
    db: &Database,
    creds: &AccountWithCredentials,
    id: &str,
) -> Result<String> {
    let Ok(uid) = id.parse::<u32>() else {
        return Ok(id.to_string());
    };

    if creds.account.imap_host.is_empty() {
        bail!("account {} has no IMAP mailbox", creds.account.username);
    }

    let mut client = imap::connect(creds)
        .await
        .context("failed to connect to IMAP to resolve draft UID")?;
    let folder = detect_drafts_folder(&mut client, db, &creds.account.id)
        .await
        .map_err(|e| anyhow::anyhow!("drafts folder detection failed: {e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!("no Drafts folder detected for {}", creds.account.username)
        })?;
    let message = imap::fetch_message(&mut client, &folder, uid)
        .await
        .map_err(|e| anyhow::anyhow!("failed to fetch draft UID {uid} from {folder}: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("draft UID {uid} not found in {folder}"))?;
    let message_id = message.message_id.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "IMAP draft UID {uid} has no Message-ID and cannot be linked safely to a local draft"
        )
    })?;
    match relink_local_draft_uid(db, &creds.account.id, uid, message_id)
        .context("failed to repair local draft UID mapping")?
    {
        LocalDraftIdentity::Current(draft_id) | LocalDraftIdentity::Relinked(draft_id) => {
            Ok(draft_id)
        }
        LocalDraftIdentity::Missing => {
            bail!(
                "IMAP draft UID {uid} is not an existing Envelope draft. Recreate/import it before editing so Bcc, attachments, and review history are preserved."
            )
        }
        LocalDraftIdentity::Ambiguous => {
            bail!(
                "IMAP draft UID {uid} matches multiple local drafts by Message-ID; refusing an ambiguous edit"
            )
        }
    }
}

/// Repair stale local UID mappings from a read of the provider Drafts folder.
/// Only one-to-one Message-ID matches are linked; duplicate server copies or
/// duplicate local rows remain visibly ambiguous for explicit edit cleanup.
fn reconcile_local_draft_uids(
    db: &Database,
    account_id: &str,
    summaries: &[MessageSummary],
) -> Result<usize> {
    let mut server_counts: HashMap<String, usize> = HashMap::new();
    for summary in summaries {
        if let Some(message_id) = summary.message_id.as_deref() {
            let key = canonical_message_id(message_id);
            if !key.is_empty() {
                *server_counts.entry(key.to_string()).or_default() += 1;
            }
        }
    }

    let mut repaired = 0;
    for summary in summaries {
        let Some(message_id) = summary.message_id.as_deref() else {
            continue;
        };
        let key = canonical_message_id(message_id);
        if key.is_empty() || server_counts.get(key).copied() != Some(1) {
            continue;
        }
        if matches!(
            relink_local_draft_uid(db, account_id, summary.uid, key)?,
            LocalDraftIdentity::Relinked(_)
        ) {
            repaired += 1;
        }
    }
    Ok(repaired)
}

/// `envelope draft edit <id>` — modify the agent-authored part of a draft.
///
/// The preserved quote/forward block is recombined automatically; the agent
/// only replaces its authored body (and may override recipient fields).
#[tokio::main]
#[allow(clippy::too_many_arguments)]
pub async fn run_edit(
    id: &str,
    account: Option<&str>,
    json: bool,
    backend: CredentialBackend,
    from: Option<&str>,
    body: Option<&str>,
    html: Option<&str>,
    to: Option<&str>,
    cc: Option<&str>,
    bcc: Option<&str>,
    subject: Option<&str>,
    add_signature: Option<bool>,
    attach_paths: &[String],
    remove_attachments: &[String],
    clear_attachments: bool,
) -> Result<()> {
    let (db, creds) = setup_credentials(account, backend)?;
    let ctx = agent_context::cli_agent(&db, json)?;
    agent_context::authorize_cli_action(
        &db,
        ctx.as_ref(),
        "draft.modify",
        &creds.account.id,
        json,
    )?;
    let resolved_id = resolve_edit_draft_id(&db, &creds, id).await?;
    if let Some(draft) = db.get_draft(&resolved_id).context("failed to get draft")? {
        agent_context::authorize_cli_action(
            &db,
            ctx.as_ref(),
            "draft.modify",
            &draft.account_id,
            json,
        )?;
    }
    let authored = AuthoredBody::new(body, html);
    let draft = modify_draft(
        &db,
        &creds,
        &resolved_id,
        from,
        &authored,
        to,
        cc,
        bcc,
        subject,
        add_signature,
        &snapshot_attachments(attach_paths)?,
        remove_attachments,
        clear_attachments,
    )
    .await?;
    emit_draft_envelope(&draft, json, Some(&authored));
    Ok(())
}

/// `envelope draft show <id>` — print the draft envelope (metadata + abridged
/// preview). No IMAP access. Resolves `sending` rows whose owner has exited
/// first, so the status shown is never a send that nothing is running.
pub fn run_show(id: &str, json: bool) -> Result<()> {
    let db = Database::open_default().context("failed to open database")?;
    recover_stale_sends(&db);
    let draft = db
        .get_draft(id)
        .context("failed to get draft")?
        .ok_or_else(|| anyhow::anyhow!("draft not found: {id}"))?;
    if json {
        println!("{}", draft_envelope_json(&draft));
    } else {
        emit_draft_envelope(&draft, false, None);
    }
    Ok(())
}

/// Recovery on a read path: a failure here must not hide the drafts the
/// reader asked for, so it is reported on stderr and the read goes on.
fn recover_stale_sends(db: &Database) {
    match db.reconcile_stale_sending_now() {
        Ok(report) => {
            for id in &report.released {
                info!("draft {id}: its sender exited before transmitting; returned to draft");
            }
            for id in &report.parked {
                warn!("draft {id}: its sender exited mid-send; parked as delivery_uncertain");
            }
        }
        Err(e) => eprintln!(
            "warning: could not recover stale sends ({e}); statuses may show `sending` for \
             sends that are no longer running"
        ),
    }
}

// ─── draft list ──────────────────────────────────────────────────────────

#[tokio::main]
pub async fn run_list(account: Option<&str>, json: bool, backend: CredentialBackend) -> Result<()> {
    let db = Database::open_default().context("failed to open database")?;
    recover_stale_sends(&db);
    let passphrase =
        credential_store::get_or_create_passphrase(backend).context("credential store error")?;
    let acct = resolve_account(&db, account)?;

    // Check if account has IMAP
    if acct.imap_host.is_empty() {
        // Send-only account: fall back to local SQLite
        return run_list_local(&db, &acct.id, json);
    }

    let creds = db
        .get_account_with_credentials(&acct.id, &passphrase)
        .context("failed to decrypt credentials")?;

    // Try IMAP first — that's the source of truth
    match imap::connect(&creds).await {
        Ok(mut client) => {
            let drafts_folder = detect_drafts_folder(&mut client, &db, &acct.id)
                .await
                .map_err(|e| anyhow::anyhow!("drafts folder detection failed: {e}"))?;
            let drafts_folder = match drafts_folder {
                Some(f) => f,
                None => {
                    warn!(
                        "no drafts folder detected for {}, falling back to local",
                        acct.username
                    );
                    return run_list_local(&db, &acct.id, json);
                }
            };

            // Fetch all messages from the Drafts folder
            let summaries = imap::fetch_inbox(&mut client, &drafts_folder, 100)
                .await
                .map_err(|e| anyhow::anyhow!("failed to fetch drafts from IMAP: {e}"))?;
            match reconcile_local_draft_uids(&db, &acct.id, &summaries) {
                Ok(count) if count > 0 => {
                    info!("repaired {count} local draft UID mapping(s) from Message-ID")
                }
                Ok(_) => {}
                Err(e) => warn!("failed to reconcile local draft UID mappings: {e}"),
            }

            if json {
                let items: Vec<serde_json::Value> = summaries
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "uid": s.uid,
                            "from": s.from_addr,
                            "to": s.to_addr,
                            "subject": s.subject,
                            "date": s.date,
                            "size": s.size,
                            "message_id": s.message_id,
                            "flags": s.flags,
                            "source": "imap",
                            "folder": drafts_folder,
                            "ui": ui::message_or_draft_ui(&db, &acct.id, s.uid, &drafts_folder),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                if summaries.is_empty() {
                    println!("No drafts for {} (IMAP: {})", acct.username, drafts_folder);
                    return Ok(());
                }

                println!("{:<8}  {:<30}  {:<40}  {}", "UID", "TO", "SUBJECT", "DATE");
                println!("{}", "-".repeat(90));
                for s in &summaries {
                    let subject_display = if s.subject.len() > 38 {
                        format!("{}...", &s.subject[..38])
                    } else {
                        s.subject.clone()
                    };
                    let to_display = if s.to_addr.len() > 28 {
                        format!("{}...", &s.to_addr[..28])
                    } else {
                        s.to_addr.clone()
                    };
                    let date_display = s.date.as_deref().unwrap_or("-");
                    println!(
                        "{:<8}  {:<30}  {:<40}  {}",
                        s.uid, to_display, subject_display, date_display,
                    );
                }
                println!("\n{} draft(s) in {} (IMAP)", summaries.len(), drafts_folder);
            }
            Ok(())
        }
        Err(e) => {
            warn!("IMAP connect failed, falling back to local: {e}");
            run_list_local(&db, &acct.id, json)
        }
    }
}

/// Fallback: list drafts from local SQLite when IMAP is unavailable.
fn run_list_local(db: &Database, account_id: &str, json: bool) -> Result<()> {
    let drafts = db
        .list_active_drafts(account_id, 100)
        .context("failed to list drafts")?;

    if json {
        let items: Vec<serde_json::Value> = drafts
            .iter()
            .map(|d| {
                serde_json::json!({
                    "id": d.id,
                    "to": d.to_addr,
                    "subject": d.subject,
                    "updated_at": d.updated_at,
                    "imap_uid": d.imap_uid,
                    "source": "local",
                    "dashboard_path": draft_dashboard_path(&d.account_id, &d.id),
                    "dashboard_url": draft_dashboard_url(&d.account_id, &d.id),
                    "review_url": draft_dashboard_url(&d.account_id, &d.id),
                    "ui": ui::draft_ui(account_id, &d.id),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else {
        if drafts.is_empty() {
            println!("No local drafts");
            return Ok(());
        }

        println!(
            "{:<36}  {:<30}  {:<40}  {}",
            "ID", "TO", "SUBJECT", "UPDATED"
        );
        println!("{}", "-".repeat(110));
        for d in &drafts {
            let subject = d.subject.as_deref().unwrap_or("-");
            let subject_display = if subject.len() > 38 {
                format!("{}...", &subject[..38])
            } else {
                subject.to_string()
            };
            let to_display = if d.to_addr.len() > 28 {
                format!("{}...", &d.to_addr[..28])
            } else {
                d.to_addr.clone()
            };
            println!(
                "{:<36}  {:<30}  {:<40}  {}",
                d.id, to_display, subject_display, d.updated_at,
            );
        }
        println!(
            "\n{} draft(s) (local only — IMAP unavailable)",
            drafts.len()
        );
    }

    Ok(())
}

// ─── draft create ────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
#[tokio::main]
pub async fn run_create(
    to: &str,
    subject: Option<&str>,
    body: Option<&str>,
    account: Option<&str>,
    json: bool,
    backend: CredentialBackend,
    from: Option<&str>,
    cc: Option<&str>,
    bcc: Option<&str>,
    in_reply_to: Option<&str>,
    attach_paths: &[String],
    confirm_new_re_subject: bool,
) -> Result<()> {
    check_new_re_subject_guard(subject, in_reply_to.is_some(), confirm_new_re_subject, json)?;

    // Check the authored body for encoding damage BEFORE it is built into
    // RFC822, appended to the provider, or cached locally — the three copies
    // must agree, and none of them should carry visible `\n` markers.
    let authored = AuthoredBody::new(body, None);

    let (db, creds) = setup_credentials(account, backend)?;
    let ctx = agent_context::cli_agent(&db, json)?;
    agent_context::authorize_cli_action(
        &db,
        ctx.as_ref(),
        "draft.create",
        &creds.account.id,
        json,
    )?;

    // Snapshot attachment bytes now so review/send preserve them even if the
    // source files later change. Fail explicitly if a file is unreadable rather
    // than creating a draft with a silently-missing attachment.
    let attachment_snapshots = snapshot_attachments(attach_paths)?;
    let attachments = decode_attachments(&attachment_snapshots)?;

    // Build RFC822 message for IMAP APPEND
    let from_addr = from
        .map(str::to_string)
        .unwrap_or_else(|| account_from_header(&creds));

    let (rfc822, message_id) = build_rfc822_draft(
        &from_addr,
        to,
        subject,
        authored.text(),
        cc,
        bcc,
        in_reply_to,
        &attachments,
    )?;

    // Check if this is a send-only account (no IMAP)
    // IMAP-first and mandatory: a draft's real home is the account's Drafts
    // folder — what Mail.app and every other IMAP client display. A local-only
    // SQLite record is invisible to those clients, so we never silently fall
    // back to it; append_draft_required fails loud on any IMAP/folder error.
    let (drafts_folder_name, imap_uid) =
        append_draft_required(&db, &creds, &rfc822, &message_id).await?;

    // ── Local SQLite record: secondary cache/reference ──
    let draft = db
        .create_draft(
            &creds.account.id,
            to,
            subject,
            authored.text(),
            None, // html_content
            in_reply_to,
            cc,
            bcc,
            Some("cli"),
        )
        .context("failed to create local draft record")?;

    // Store the IMAP UID in the local DB if we got one
    if let Some(uid) = imap_uid {
        if let Err(e) = db.update_draft_imap_uid(&draft.id, uid) {
            warn!("failed to store IMAP UID in local DB: {e}");
        }
    }

    // Store the message_id in local DB
    if !message_id.is_empty() {
        let _ = db.mark_draft_message_id(&draft.id, &message_id);
    }

    // The local row is the durable index for this provider copy. Persist both
    // the send-as identity and APPEND provenance even when post-APPEND UID
    // discovery missed, so a later edit knows an exact old copy may exist.
    let mut metadata = serde_json::json!({
        "agent_body_text": authored.text(),
        "agent_body_html": null,
        "signature_applied": false,
        "storage": {
            "imap_synced": true,
            "imap_folder": drafts_folder_name,
            "local_only": false,
        }
    });
    if let Some(from_override) = from {
        metadata
            .as_object_mut()
            .expect("draft metadata is an object")
            .insert("from".to_string(), serde_json::json!(from_override));
    }
    db.set_draft_metadata(&draft.id, &metadata)
        .context("failed to persist draft storage metadata")?;

    // Persist the (non-secret metadata + base64 payload) attachment snapshots so
    // a later `draft send` re-includes them rather than silently dropping.
    if !attachment_snapshots.is_empty() {
        db.update_draft_attachments(&draft.id, &attachment_snapshots)
            .context("failed to persist draft attachments")?;
    }
    let attachment_summary = attachment_summaries(&attachment_snapshots);

    let dashboard_path = draft_dashboard_path(&creds.account.id, &draft.id);
    let dashboard_url = draft_dashboard_url(&creds.account.id, &draft.id);

    if json {
        let mut payload = serde_json::json!({
                "id": draft.id,
                "to": draft.to_addr,
                "subject": draft.subject,
                "cc": cc,
                "bcc": bcc,
                "in_reply_to": in_reply_to,
                "attachments": attachment_summary,
                "imap_synced": true,
                "imap_uid": imap_uid,
                "imap_folder": drafts_folder_name,
                "local_only": false,
                "sync_status_reason": serde_json::Value::Null,
                "dashboard_path": dashboard_path,
                "dashboard_url": dashboard_url,
                "review_url": dashboard_url,
                "metadata": {
                    "dashboard_path": dashboard_path,
                    "dashboard_url": dashboard_url,
                    "review_url": dashboard_url,
                },
                "warning": serde_json::Value::Null,
                "ui": ui::draft_ui(&creds.account.id, &draft.id),
        });
        attach_notice(&mut payload, &authored);
        println!("{payload}");
    } else {
        println!("Draft created: {}", draft.id);
        println!("  To:      {}", draft.to_addr);
        if let Some(ref s) = draft.subject {
            println!("  Subject: {s}");
        }
        if let Some(c) = cc {
            println!("  CC:      {c}");
        }
        if !attachment_summary.is_empty() {
            println!("  Attachments: {}", attachment_summary.len());
            for a in &attachment_summary {
                println!(
                    "    - {} ({} bytes, {})",
                    a["filename"].as_str().unwrap_or("attachment"),
                    a["size"].as_u64().unwrap_or(0),
                    a["content_type"]
                        .as_str()
                        .unwrap_or("application/octet-stream"),
                );
            }
        }
        println!("  Review:  {dashboard_url}");
        if let Some(uid) = imap_uid {
            println!("  IMAP:    saved to {drafts_folder_name} (UID {uid})");
        } else {
            println!("  IMAP:    saved to {drafts_folder_name} (UID pending)");
        }
        authored.print_notice(Some(&dashboard_url));
    }

    Ok(())
}

// ─── draft send ──────────────────────────────────────────────────────────

#[tokio::main]
pub async fn run_send(
    id: &str,
    account: Option<&str>,
    attr: &[String],
    json: bool,
    backend: CredentialBackend,
    cooldown_seconds: Option<i64>,
    send_now: bool,
    confirm_send_now: bool,
) -> Result<()> {
    use envelope_email_transport::outbound::{
        IMMEDIATE_SEND_CONFIRM_CODE, SendDisposition, resolve_cooldown_seconds, resolve_disposition,
    };
    use envelope_email_transport::{SendMode, SendPolicyDecision, SendPolicyInput, evaluate};

    // ── Agent policy (with ENVELOPE_AGENT_TOKEN) ──
    // The same evaluation MCP send_draft runs: the agent's send grant, its
    // ceiling, its recipient allowlist, and a human approval of this revision.
    // Without a token this is the operator and nothing here applies.
    let (agent, admitted_revision) = {
        let db = Database::open_default().context("failed to open database")?;
        let agent = super::agent_context::cli_agent(&db, json)?;
        let admitted_revision = match &agent {
            None => None,
            Some(ctx) => {
                let draft = db
                    .get_draft(id)
                    .context("failed to load draft")?
                    .ok_or_else(|| anyhow::anyhow!("draft not found: {id}"))?;
                super::agent_context::authorize_cli_action(
                    &db,
                    Some(ctx),
                    "send",
                    &draft.account_id,
                    json,
                )?;
                let send_mode = ctx.clamp_send_mode(SendMode::AutonomousSend);
                let authority =
                    super::agent_context::agent_policy_input(Some(ctx), false, &[], Some(&draft));
                let policy_input = SendPolicyInput {
                    to: &draft.to_addr,
                    cc: draft.cc_addr.as_deref(),
                    bcc: draft.bcc_addr.as_deref(),
                    confirm_send: authority.confirm_send,
                    allow_recipients: authority.allow_recipients,
                };
                let decision = evaluate(send_mode, &policy_input);
                super::send::record_send_policy_event(
                    &db,
                    &draft.account_id,
                    send_mode,
                    &decision,
                    &policy_input,
                    Some(&ctx.agent_id),
                )?;
                match decision {
                    SendPolicyDecision::Allowed => Some(draft.revision),
                    SendPolicyDecision::DraftOnly => {
                        if json {
                            println!(
                                "{}",
                                crate::commands::contract::send_body::mcp_drafted(
                                    serde_json::json!(send_mode),
                                    &draft.id,
                                    ui::draft_ui(&draft.account_id, &draft.id),
                                )
                            );
                        } else {
                            println!(
                                "Not sent: this agent may only draft ({send_mode}). Draft ID: {}",
                                draft.id
                            );
                        }
                        return Ok(());
                    }
                    SendPolicyDecision::Denied(denial) => {
                        if send_mode == SendMode::ConfirmSend {
                            db.hold_draft_for_approval(&draft.id)
                                .context("failed to hold the draft for approval")?;
                        }
                        if json {
                            let mut refusal = serde_json::json!({
                                "status": "denied",
                                "error": denial,
                                "send_mode": send_mode,
                                "draft_id": draft.id,
                                "ui": ui::draft_ui(&draft.account_id, &draft.id),
                            });
                            if send_mode == SendMode::ConfirmSend {
                                refusal["confirmation"] =
                                    super::agent_context::human_approval_hint();
                            }
                            println!("{refusal}");
                        }
                        bail!("send denied by policy: {} ({})", denial.reason, denial.code);
                    }
                }
            }
        };
        (agent, admitted_revision)
    };
    let agent_id = super::agent_context::agent_id_of(agent.as_ref());

    // ── Attribution precheck (before ANY side effect, incl. queueing) ──
    //
    // Capture the EXACT validated revision + resolution here so the queue CAS
    // binds to the revision the declaration was validated against — never a
    // reloaded, possibly concurrently-edited newer revision. The db is scoped so
    // no connection is held across the later async send.
    let declared: Vec<String> = attr.to_vec();
    let precheck = {
        let db = Database::open_default().context("failed to open database")?;
        let precheck = precheck_draft(&db, id, SendSurface::Cli, &declared, agent_id)?;
        if let Some(outcome) = &precheck.refusal {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": outcome.status_str(),
                        "draft_id": id,
                        "error": outcome.error_json(),
                    })
                );
            }
            anyhow::bail!("{}", outcome.reason_string());
        }
        precheck
    };
    if admitted_revision.is_some_and(|revision| revision != precheck.revision) {
        let refusal = draft_changed_since_admitted(id);
        if json {
            println!("{refusal}");
        }
        bail!(
            "{}",
            refusal["error"]["reason"].as_str().unwrap_or_default()
        );
    }

    // ── Default actual-send cooldown (outbox queueing) ──
    // `draft send` queues by default: it sets send_after on the draft so the
    // scheduled-send sweep transmits it later (after the Governor gate permits
    // it). Immediate transmission requires an explicit, confirmed bypass.
    let cooldown = resolve_cooldown_seconds(cooldown_seconds);
    match resolve_disposition(cooldown, send_now, confirm_send_now) {
        SendDisposition::NeedsConfirmation => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "denied",
                        "draft_id": id,
                        "error": {
                            "code": IMMEDIATE_SEND_CONFIRM_CODE,
                            "reason": "immediate send bypasses the outbox cooldown; pass --send-now together with --confirm-send-now",
                        },
                    })
                );
            }
            anyhow::bail!(
                "immediate send requires confirmation: pass --send-now together with --confirm-send-now"
            );
        }
        SendDisposition::Queue {
            cooldown_seconds: cd,
        } => {
            let db = Database::open_default().context("failed to open database")?;
            let send_at = (chrono::Utc::now() + chrono::Duration::seconds(cd))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            // One atomic CAS bound to the EXACT revision the declaration was
            // validated against at precheck (never a reloaded revision): a
            // concurrent material edit conflicts rather than binding a stale
            // declaration or leaving a partial schedule; a re-queued
            // pending_review draft transitions to the due `draft` status.
            queue_bot_draft_for_send(
                &db,
                id,
                precheck.revision,
                &send_at,
                &declared,
                &envelope_email_store::QueueContext {
                    surface: "cli_draft_send",
                    agent_id,
                    cooldown_seconds: Some(cd),
                },
            )?;
            // The additive success block is built from the SAME validated
            // resolution — no re-resolve that could observe edited content.
            let queued_attribution =
                envelope_email_transport::attribution_persist::success_attribution_block(
                    &precheck.resolution,
                    None,
                    None,
                    true,
                );
            if json {
                println!(
                    "{}",
                    crate::commands::contract::send_body::draft_scheduled(
                        false,
                        id,
                        &send_at,
                        cd,
                        queued_attribution,
                        ui::draft_ui(&precheck.account_id, id),
                    )
                );
            } else {
                println!(
                    "Queued draft {id} for send after {cd}s cooldown (at {send_at}). \
                     Real send happens via the scheduled-send sweep, after the Governor gate."
                );
            }
            return Ok(());
        }
        SendDisposition::Immediate => {}
    }

    // Catalog event: the caller approved this draft for immediate send
    // (--send-now --confirm-send-now), attributed to the agent when a token
    // is set.
    {
        let db = Database::open_default().context("failed to open database")?;
        if let Some(draft) = db.get_draft(id).context("failed to load draft")? {
            db.emit_catalog_event(
                &draft.account_id,
                envelope_email_store::event_catalog::DRAFT_APPROVED,
                Some(serde_json::json!({ "draft_id": id })),
                agent_id,
            )
            .context("audit_unavailable: could not record the send approval; nothing was sent")?;
        }
    }

    let outcome = match send_existing_draft(
        id,
        account,
        backend,
        SendSurface::Cli,
        &declared,
        agent_id,
        admitted_revision,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            // An unknown outcome is a result (exit 0): the caller reads
            // `status` and must not treat the draft as sent.
            if let Some(body) = super::send_attempt::uncertain_outcome(&e) {
                if json {
                    println!("{body}");
                } else {
                    super::send_attempt::print_uncertain(body);
                }
                return Ok(());
            }
            if json
                && let Some(not_confirmed) =
                    e.downcast_ref::<super::send_attempt::SendNotConfirmed>()
            {
                println!("{}", not_confirmed.body);
            }
            return Err(e);
        }
    };
    if json {
        println!("{}", outcome.json);
    } else {
        println!("Draft {id} sent to {}", outcome.to_addr);
        println!("Subject: {}", outcome.subject);
        println!("Message-ID: {}", outcome.message_id);
        match (outcome.sent_folder.as_deref(), outcome.sent_uid) {
            (Some(folder), Some(uid)) => {
                println!("Sent UID: {uid} ({folder})");
                if let Some(ref url) = outcome.sent_url {
                    println!("Sent URL: {url}");
                }
            }
            (Some(folder), None) => println!(
                "Sent UID: unavailable in {folder} ({})",
                outcome.lookup_status
            ),
            (None, None) => println!("Sent UID: unavailable ({})", outcome.lookup_status),
            (None, Some(uid)) => println!("Sent UID: {uid}"),
        }
    }
    if outcome.unrecorded {
        bail!(
            "draft {id} was accepted by the server (message_id={}) but Envelope could not \
             record it as sent; it is parked and will never be re-sent. Check the Sent folder \
             or the recipient, then `envelope draft discard {id}`.",
            outcome.message_id
        );
    }
    Ok(())
}

/// Structured result of sending an existing draft. Carries both the JSON
/// contract payload and the discrete fields the human CLI output needs, so the
/// silent send primitive can serve the CLI, MCP, and any other surface without
/// printing to stdout (which would corrupt the MCP stdio transport).
/// True when a provider draft copy may exist for this draft — from durable
/// storage provenance OR a recorded UID, never UID alone: APPEND can succeed
/// while the post-APPEND UID lookup returns `None`, leaving `imap_uid` NULL
/// with a real copy on the server (`metadata.storage.imap_synced == true`).
/// Only genuinely local-only drafts (`imap_synced` false/absent, no UID) may
/// APPEND a fresh copy without clearing an old one first.
fn provider_copy_may_exist(draft: &Draft) -> bool {
    if draft.imap_uid.is_some() {
        return true;
    }
    draft
        .metadata
        .as_ref()
        .and_then(|m| m.get("storage"))
        .and_then(|s| s.get("imap_synced"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Refuse any modify/send when the resolved credential context does not
/// belong to the draft's account. Checked BEFORE any claim, local mutation,
/// or provider/network side effect — a mismatched `--account` must never
/// touch another account's mailbox with the wrong credentials.
fn ensure_draft_account_binding(
    draft_id: &str,
    draft_account_id: &str,
    creds_account_id: &str,
    creds_username: &str,
) -> Result<()> {
    if draft_account_id != creds_account_id {
        bail!(
            "draft {draft_id} belongs to account {draft_account_id}, but the resolved \
             credentials are for {creds_username} ({creds_account_id}) — refusing before \
             any mailbox or network side effect. Drop --account or pass the draft's own account."
        );
    }
    Ok(())
}

pub(crate) struct SentDraftOutcome {
    pub json: serde_json::Value,
    pub to_addr: String,
    pub subject: String,
    pub message_id: String,
    pub sent_folder: Option<String>,
    pub sent_uid: Option<u32>,
    pub sent_url: Option<String>,
    pub lookup_status: &'static str,
    /// The server accepted the message but its `sent` state was not recorded.
    pub unrecorded: bool,
}

impl SentDraftOutcome {
    /// The recorded outcome of an already-sent draft: `draft send` of a sent
    /// draft answers from the record and sends nothing.
    fn replay(draft: &Draft) -> Self {
        let json = super::send_attempt::sent_replay(draft);
        Self {
            to_addr: draft.to_addr.clone(),
            subject: draft.subject.clone().unwrap_or_default(),
            message_id: draft.message_id.clone().unwrap_or_default(),
            sent_folder: json["sent_folder"].as_str().map(str::to_string),
            sent_uid: json["sent_uid"].as_u64().map(|uid| uid as u32),
            sent_url: None,
            lookup_status: "recorded",
            unrecorded: false,
            json,
        }
    }
}

/// Attribution precheck for a draft-send **before any side effect** (queueing or
/// SMTP). Loads the draft, derives its sanitized send context, and returns the
/// canonical refusal outcome for an unattributed/invalid request; `None` to
/// proceed. No Governor spawn on refusal.
/// The validated attribution precheck for a draft-send, produced BEFORE any
/// side effect (queueing or SMTP). It captures the exact state the queue CAS
/// must bind to, so a concurrent material edit conflicts instead of inheriting a
/// stale declaration.
pub(crate) struct DraftSendPrecheck {
    /// The row `revision` at validation time. The atomic queue CAS
    /// ([`queue_bot_draft_for_send`]) binds to exactly this value; a concurrent
    /// edit (revision moved) then conflicts rather than binding the validated
    /// declaration to newer, unvalidated content.
    pub revision: i64,
    /// The draft's account id, captured at validation so the queue path can emit
    /// its catalog/UI metadata without a second load.
    pub account_id: String,
    /// The resolved attribution (declared ∪ host-derived), for the additive
    /// success `attribution` block. Never a score/weight/threshold.
    pub resolution: envelope_email_transport::attribution::AttributionResolution,
    /// `Some` when the attribution precondition refuses the send before any side
    /// effect (unattributed/invalid on a bot surface); the refusal is already
    /// recorded in the audit log. `None` when the send may proceed.
    pub refusal: Option<envelope_email_transport::outbound::GovernorOutcome>,
}

/// Resolve and validate a draft-send's attribution BEFORE any side effect, and
/// return the exact revision + resolution the queue CAS must bind to.
///
/// This is a `Result`, not an `Option`: a load failure (missing draft/account,
/// DB error) is a real error propagated to the caller, never silently swallowed
/// into a "proceed" outcome. The returned `revision` is the row revision the
/// declaration was validated against; callers MUST pass it back into
/// [`queue_bot_draft_for_send`] rather than reloading — a reload could pick up a
/// concurrently-edited newer revision and bind the stale declaration to it.
pub(crate) fn precheck_draft(
    db: &Database,
    draft_id: &str,
    surface: SendSurface,
    declared: &[String],
    agent_id: Option<&str>,
) -> Result<DraftSendPrecheck> {
    let draft = db
        .get_draft(draft_id)
        .context("failed to load draft for attribution precheck")?
        .ok_or_else(|| anyhow::anyhow!("draft not found: {draft_id}"))?;
    let acct = db
        .get_account(&draft.account_id)
        .context("failed to load account for attribution precheck")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "account not found for draft {draft_id}: {}",
                draft.account_id
            )
        })?;
    let attachments = draft_attachment_stubs(&draft);
    let gov_req = super::governor_gate::governor_request(
        db,
        &draft.account_id,
        super::governor_gate::account_domain(&acct.username),
        draft.subject.as_deref().unwrap_or(""),
        &draft.to_addr,
        draft.cc_addr.as_deref(),
        draft.bcc_addr.as_deref(),
        surface,
        Some(draft_id),
        &attachments,
        draft.in_reply_to.as_deref(),
        draft.text_content.as_deref(),
        draft.html_content.as_deref(),
        declared,
    );
    // `governor_request` always resolves attribution, so this is present; treat a
    // missing resolution as a hard error rather than silently proceeding.
    let resolution = gov_req.resolution.clone().ok_or_else(|| {
        anyhow::anyhow!("attribution resolution unavailable for draft {draft_id}")
    })?;
    let refusal =
        super::governor_gate::precheck_attribution(db, &draft.account_id, &gov_req, agent_id)?;
    Ok(DraftSendPrecheck {
        revision: draft.revision,
        account_id: draft.account_id.clone(),
        resolution,
        refusal,
    })
}

/// Body-free attachment stubs (filename + content_type only) for deriving
/// host attribution facts (`has_attachment`, `sensitive_attachment`, count)
/// without rehydrating the snapshotted bytes.
fn draft_attachment_stubs(
    draft: &envelope_email_store::Draft,
) -> Vec<envelope_email_transport::smtp::Attachment> {
    draft
        .attachments
        .iter()
        .map(|s| envelope_email_transport::smtp::Attachment {
            filename: s
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("attachment")
                .to_string(),
            content_type: s
                .get("content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream")
                .to_string(),
            data: Vec::new(),
        })
        .collect()
}

/// Atomically queue a bot draft for scheduled sending: bind the bot's validated
/// declaration to `expected_revision`, set `send_after`, and transition the row
/// to the due `draft` status in ONE store compare-and-set (see
/// [`Database::queue_draft_for_send`]).
///
/// `expected_revision` is the revision the declaration was validated against. A
/// concurrent material edit (revision moved) fails with a conflict and leaves
/// nothing scheduled or persisted — a stale declaration is never bound to newer
/// content, and no partial schedule survives.
pub(crate) fn queue_bot_draft_for_send(
    db: &Database,
    draft_id: &str,
    expected_revision: i64,
    send_after: &str,
    declared: &[String],
    context: &envelope_email_store::QueueContext<'_>,
) -> Result<()> {
    let attribution = envelope_email_transport::attribution_persist::PersistedDeclaration::new_bot(
        declared,
        expected_revision,
    )
    .to_value();
    db.queue_draft_for_send(
        draft_id,
        expected_revision,
        send_after,
        &attribution,
        context,
    )
    .context("failed to atomically queue draft (declaration + schedule + due status)")
}

/// The refusal for a draft that changed after an agent's send policy admitted
/// it: the decision covered the earlier revision only.
pub(crate) fn draft_changed_since_admitted(draft_id: &str) -> serde_json::Value {
    serde_json::json!({
        "status": "denied",
        "draft_id": draft_id,
        "retryable": true,
        "error": {
            "code": "draft_changed",
            "reason": "the draft changed after the send policy admitted it; check it and send again",
        },
    })
}

/// Send an already-created draft (by local UUID or IMAP UID) without printing
/// anything. The draft id is the operation key: the row is claimed for one
/// attempt, transmitted through the shared attempt core, and left `sent`,
/// released (nothing sent), or `delivery_uncertain`. Rerunning it on a `sent`
/// draft answers from the record; on a `sending` row whose owner has exited,
/// recovery resolves the row first.
///
/// `admitted_revision` is the revision an agent's send policy admitted; any
/// other revision is refused before the claim.
pub(crate) async fn send_existing_draft(
    id: &str,
    account: Option<&str>,
    backend: CredentialBackend,
    surface: SendSurface,
    declared: &[String],
    agent_id: Option<&str>,
    admitted_revision: Option<i64>,
) -> Result<SentDraftOutcome> {
    use super::send_attempt::{
        AttemptSurface, SendNotConfirmed, claim_row, state_report, transmit_claimed,
    };
    use envelope_email_transport::smtp_submit::AccountConnector;

    let db = Database::open_default().context("failed to open database")?;
    let passphrase =
        credential_store::get_or_create_passphrase(backend).context("credential store error")?;
    db.reconcile_stale_sending_now()
        .context("could not recover stale sends before sending")?;

    // `id` can be either a local draft UUID or an IMAP UID (numeric).
    let is_imap_uid = id.parse::<u32>().is_ok();
    let local_draft = db.get_draft(id).context("failed to get draft")?;

    // Resolve account
    let acct = match account {
        Some(a) => resolve_account(&db, Some(a))?,
        None => {
            if let Some(ref d) = local_draft {
                db.get_account(&d.account_id)
                    .context("database error")?
                    .ok_or_else(|| {
                        anyhow::anyhow!("account not found for draft: {}", d.account_id)
                    })?
            } else {
                let acct = db
                    .default_account()
                    .context("failed to query default account")?;
                acct.ok_or_else(|| {
                    anyhow::anyhow!(
                        "no --account specified and no default account. \
                         Use --account to specify which account this IMAP draft belongs to."
                    )
                })?
            }
        }
    };

    let creds = db
        .get_account_with_credentials(&acct.id, &passphrase)
        .context("failed to decrypt credentials")?;

    // ── Resolve raw numeric IMAP ids to the local draft record (fail closed) ──
    // Every send rides the durable claim of a LOCAL draft. A bare IMAP UID is
    // resolved through the existing account+imap_uid mapping; if no local
    // record exists there is no revision to claim and no persisted cleanup
    // identity, so the send is refused with an import/review path instead of
    // an unclaimed compose-and-guess flow.
    let draft = match local_draft {
        Some(d) => d,
        None if is_imap_uid => {
            let uid: u32 = id.parse().unwrap();
            match db
                .get_draft_by_imap_uid(&acct.id, uid)
                .context("failed to resolve IMAP draft to a local record")?
            {
                Some(d) => d,
                None => bail!(
                    "IMAP draft UID {uid} in account {} has no local Envelope draft record \
                     and cannot be sent safely. Review it first (dashboard Drafts view or \
                     `envelope draft list --account {}`) or recreate it as an Envelope draft.",
                    acct.username,
                    acct.username
                ),
            }
        }
        None => bail!("draft not found: {id}"),
    };

    // ── Bind credentials to the draft's account (before any network work) ──
    ensure_draft_account_binding(&draft.id, &draft.account_id, &acct.id, &acct.username)?;
    if admitted_revision.is_some_and(|revision| revision != draft.revision) {
        return Err(SendNotConfirmed {
            body: draft_changed_since_admitted(&draft.id),
        }
        .into());
    }

    // ── Exclusive durable send claim ──
    // An in-flight claim, a provider sync, a concurrent edit (stale revision),
    // or any non-`draft` status loses here instead of double-sending or
    // transmitting a stale snapshot.
    let label = match surface {
        SendSurface::Mcp => "mcp_send_draft",
        _ => "cli_draft_send",
    };
    let message_id = format!(
        "<{}>",
        envelope_email_transport::smtp::generate_message_id(&creds)
    );
    let start = envelope_email_store::AttemptStart::new(&message_id, label, agent_id);
    let Some(held) = claim_row(&db, &draft, &start)? else {
        let current = db
            .get_draft(&draft.id)?
            .ok_or_else(|| anyhow::anyhow!("draft vanished: {}", draft.id))?;
        if current.status == envelope_email_store::DraftStatus::Sent {
            db.record_send_replay(&current.id, agent_id, label)?;
            return Ok(SentDraftOutcome::replay(&current));
        }
        return Err(SendNotConfirmed {
            body: state_report(&current),
        }
        .into());
    };

    // ── Content: the IMAP copy is the source of truth when one exists ──
    let claimed = held.claim.draft.clone();
    let outgoing = match outgoing_for_draft(&db, &creds, &claimed).await {
        Ok(outgoing) => outgoing,
        Err(e) => {
            db.release_attempt(
                &claimed.id,
                &held.claim.token,
                envelope_email_store::DraftStatus::Draft,
                envelope_email_store::ReleaseBasis::NotStarted,
                "content_unavailable",
                None,
                None,
            )?;
            return Err(e);
        }
    };

    let sent = transmit_claimed(
        &db,
        &creds,
        held,
        &outgoing,
        &AttemptSurface {
            governor: surface,
            declared,
            agent_id,
        },
        super::send_attempt::Gate::Run,
        &AccountConnector::new(&creds),
    )
    .await?;

    let mut json = super::send_attempt::sent_json(&sent, &outgoing, &acct.id);
    json["draft_id"] = serde_json::json!(id);
    if let Some(map) = json.as_object_mut() {
        map.remove("sent");
    }
    let sent_url = sent.copy.proof.message_url(&acct.id);
    Ok(SentDraftOutcome {
        json,
        to_addr: outgoing.to,
        subject: outgoing.subject,
        message_id: sent.message_id,
        sent_folder: sent.copy.proof.folder.clone(),
        sent_uid: sent.copy.proof.uid,
        sent_url,
        lookup_status: sent.copy.proof.lookup_status,
        unrecorded: !sent.warnings.is_empty(),
    })
}

/// The message to transmit for a claimed draft: fetched from the provider
/// Drafts copy when the draft is synced there (threading from local metadata
/// first), otherwise from the local row.
async fn outgoing_for_draft(
    db: &Database,
    creds: &AccountWithCredentials,
    draft: &Draft,
) -> Result<super::send_attempt::Outgoing> {
    let local = super::send_attempt::Outgoing::of_draft(draft, creds)?;
    let Some(uid) = draft.imap_uid else {
        return Ok(local);
    };
    if creds.account.imap_host.is_empty() {
        return Ok(local);
    }
    let (meta_in_reply_to, meta_references, _) = threading_for_draft(draft);
    let mut client = imap::connect(creds)
        .await
        .context("failed to connect to IMAP to fetch draft")?;
    let drafts_folder = detect_drafts_folder(&mut client, db, &draft.account_id)
        .await
        .map_err(|e| anyhow::anyhow!("drafts folder detection failed: {e}"))?
        .unwrap_or_else(|| "Drafts".to_string());
    let msg = imap::fetch_message(&mut client, &drafts_folder, uid)
        .await
        .map_err(|e| anyhow::anyhow!("failed to fetch draft UID {uid} from IMAP: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("draft UID {uid} not found in IMAP {drafts_folder}"))?;

    // Prefer locally-stored threading metadata; fall back to the headers
    // carried on the IMAP draft itself.
    let in_reply_to = meta_in_reply_to.or(msg.in_reply_to.clone());
    let references = if !meta_references.is_empty() {
        meta_references
    } else {
        msg.references
            .as_deref()
            .map(envelope_email_transport::threading::parse_references)
            .unwrap_or_default()
    };
    let references = envelope_email_transport::reply::ensure_references_chain(
        &references,
        in_reply_to.as_deref(),
    );
    Ok(super::send_attempt::Outgoing {
        to: msg.to_addr,
        subject: msg.subject,
        text: msg.text_body,
        html: msg.html_body,
        cc: msg.cc_addr,
        bcc: None,
        reply_to: None,
        in_reply_to,
        references,
        ..local
    })
}

/// Best-effort deletion of a sent draft's provider Drafts copy, only after its
/// sent state is recorded. The copy is the one named by the cleanup record
/// written with that sent state; only the single exact Message-ID match in
/// the detected Drafts folder is deleted. The outcome is settled on the
/// record, so a failure here is retried by `envelope serve`'s next sweep.
pub(crate) async fn cleanup_provider_draft_copy(
    db: &Database,
    creds: &AccountWithCredentials,
    draft_id: &str,
) -> bool {
    use envelope_email_transport::draft_cleanup::{
        delete_provider_draft_exact, resolve_sent_cleanup_target, settle_provider_draft_cleanup,
    };
    let row = match db.get_draft(draft_id) {
        Ok(Some(row)) if row.pending_provider_draft_cleanup().is_some() => row,
        Ok(_) => return false,
        Err(e) => {
            warn!("draft {draft_id}: could not read its Drafts cleanup record: {e}");
            return false;
        }
    };
    let target = resolve_sent_cleanup_target(db, &row);
    let folder = target.as_ref().ok().map(|target| target.folder.clone());
    let result = match target {
        Err(reason) => Err(reason.to_string()),
        Ok(target) => match imap::connect(creds).await {
            Ok(mut client) => delete_provider_draft_exact(&mut client, &target)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(format!("IMAP connect failed: {e}")),
        },
    };
    settle_provider_draft_cleanup(db, draft_id, folder.as_deref(), result)
}

// ─── draft discard ───────────────────────────────────────────────────────

#[tokio::main]
pub async fn run_discard(
    id: &str,
    json: bool,
    account: Option<&str>,
    backend: CredentialBackend,
) -> Result<()> {
    let db = Database::open_default().context("failed to open database")?;
    let ctx = agent_context::cli_agent(&db, json)?;

    let is_imap_uid = id.parse::<u32>().is_ok();
    let local_draft = db.get_draft(id).context("failed to get draft")?;
    if let Some(draft) = &local_draft {
        agent_context::authorize_cli_action(
            &db,
            ctx.as_ref(),
            "draft.modify",
            &draft.account_id,
            json,
        )?;
    }

    let imap_uid: Option<u32> = if let Some(ref d) = local_draft {
        d.imap_uid
    } else if is_imap_uid {
        Some(id.parse::<u32>().unwrap())
    } else {
        None
    };

    // ── Delete from IMAP Drafts folder (primary) ──
    if let Some(uid) = imap_uid {
        let acct = match account {
            Some(a) => resolve_account(&db, Some(a))?,
            None => {
                if let Some(ref d) = local_draft {
                    db.get_account(&d.account_id)
                        .context("database error")?
                        .ok_or_else(|| {
                            anyhow::anyhow!("account not found for draft: {}", d.account_id)
                        })?
                } else {
                    let acct = db
                        .default_account()
                        .context("failed to query default account")?;
                    acct.ok_or_else(|| {
                        anyhow::anyhow!("no --account specified and no default account")
                    })?
                }
            }
        };
        agent_context::authorize_cli_action(&db, ctx.as_ref(), "draft.modify", &acct.id, json)?;
        let passphrase = credential_store::get_or_create_passphrase(backend)
            .context("credential store error")?;

        if !acct.imap_host.is_empty() {
            let creds = db
                .get_account_with_credentials(&acct.id, &passphrase)
                .context("failed to decrypt credentials")?;

            match imap::connect(&creds).await {
                Ok(mut client) => {
                    let drafts_folder = detect_drafts_folder(&mut client, &db, &acct.id)
                        .await
                        .map_err(|e| anyhow::anyhow!("drafts folder detection failed: {e}"))?
                        .unwrap_or_else(|| "Drafts".to_string());

                    if let Err(e) = imap::delete_message(&mut client, &drafts_folder, uid).await {
                        warn!(
                            "failed to delete draft from IMAP {} (UID {uid}): {e}",
                            drafts_folder
                        );
                    }
                }
                Err(e) => {
                    warn!("failed to connect to IMAP to discard draft: {e}");
                }
            }
        }
    }

    // ── Delete local SQLite record (secondary) ──
    if local_draft.is_some() {
        let discarded = db.discard_draft(id).context("failed to discard draft")?;
        if !discarded {
            warn!("local draft {id} was not discardable (status may have changed)");
        }
    } else if !is_imap_uid {
        bail!("draft not found: {id}");
    }

    if json {
        let ui_meta = local_draft
            .as_ref()
            .map(|d| ui::draft_ui(&d.account_id, id))
            .unwrap_or_else(ui::root_ui);
        println!(
            "{}",
            serde_json::json!({
                "action": "discard",
                "draft_id": id,
                "imap_deleted": imap_uid.is_some(),
                "local_deleted": local_draft.is_some(),
                "ui": ui_meta,
            })
        );
    } else {
        println!("Draft {id} discarded");
        if imap_uid.is_some() {
            println!("  IMAP: deleted from Drafts folder");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use envelope_email_store::models::DraftStatus;

    fn source_attachment(
        filename: &str,
        bytes: &[u8],
        message_id: Option<&str>,
    ) -> (imap::DownloadedAttachment, String) {
        (
            imap::DownloadedAttachment {
                filename: filename.to_string(),
                content_type: "application/octet-stream".to_string(),
                bytes: bytes.to_vec(),
                message_id: message_id.map(str::to_string),
                content_fingerprint: None,
            },
            "application/octet-stream".to_string(),
        )
    }

    #[test]
    fn a_forward_carries_no_attachment_the_download_gate_refuses() {
        let db = Database::open_memory().unwrap();
        let account_id = "acct-1";
        db.add_tag(
            account_id,
            "flagged@example.test",
            "threat:malware",
            Some(9),
            Some("INBOX"),
        )
        .unwrap();
        for (downloads, refused) in [
            (
                vec![
                    source_attachment("notes.txt", b"hi", None),
                    source_attachment("invoice.pdf.exe", b"MZ\x90", None),
                ],
                "invoice.pdf.exe",
            ),
            (
                vec![source_attachment(
                    "notes.txt",
                    b"hi",
                    Some("flagged@example.test"),
                )],
                "notes.txt",
            ),
        ] {
            let err = forwarded_attachment_snapshots(&db, account_id, 7, downloads)
                .expect_err("a blocked attachment refuses the forward");
            let err = format!("{err:#}");
            assert!(err.contains("attachment_blocked"), "{err}");
            assert!(err.contains(refused), "{err}");
        }
        let fine = forwarded_attachment_snapshots(
            &db,
            account_id,
            7,
            vec![source_attachment("notes.txt", b"hi", None)],
        )
        .unwrap();
        assert_eq!(fine.len(), 1);
        assert_eq!(fine[0]["filename"], "notes.txt");
    }

    #[test]
    fn draft_dashboard_path_encodes_account_and_draft_segments() {
        assert_eq!(
            draft_dashboard_path("editor@spainexpat.com", "draft id/1"),
            "/accounts/editor%40spainexpat.com/drafts/draft%20id%2F1"
        );
    }

    #[test]
    fn draft_dashboard_url_uses_supplied_base_without_double_slash() {
        assert_eq!(
            draft_dashboard_url_with_base(
                "http://localhost:1111/",
                "editor@spainexpat.com",
                "draft-123",
            ),
            "http://localhost:1111/accounts/editor%40spainexpat.com/drafts/draft-123"
        );
    }

    fn drafts_test_config_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "envelope-drafts-dashboard-test-{}-{name}.json",
            std::process::id()
        ))
    }

    #[test]
    fn draft_urls_ignore_configured_dashboard_origins() {
        let path = drafts_test_config_path("configured-origin-ignored");
        let _ = std::fs::remove_file(&path);
        let _guard = crate::commands::config::isolated_dashboard_config(path.clone());
        std::fs::write(
            &path,
            r#"{"dashboard":{"base_url":"https://stale-config.example"}}"#,
        )
        .unwrap();

        let account = "editor@spainexpat.com";
        let draft = "draft-123";
        let top_level = draft_dashboard_url(account, draft);
        let ui = ui::draft_ui(account, draft);
        let expected = "http://localhost:3141/accounts/editor%40spainexpat.com/drafts/draft-123";

        assert_eq!(top_level, expected);
        assert_eq!(ui["review_url"], expected);
        assert_eq!(ui["dashboard_url"], "http://localhost:3141");
        // Top-level draft URL must agree with the nested UI review URL.
        assert_eq!(top_level, ui["review_url"].as_str().unwrap());
    }

    #[test]
    fn gmail_smtp_auto_saves_sent_mail() {
        assert!(provider_auto_saves_sent(Some("gmail"), "smtp.gmail.com"));
        assert!(provider_auto_saves_sent(None, "smtp.gmail.com"));
        assert!(provider_auto_saves_sent(
            Some("google_workspace"),
            "smtp.example.com"
        ));
    }

    #[test]
    fn generic_smtp_still_needs_sent_append() {
        assert!(!provider_auto_saves_sent(Some("migadu"), "smtp.migadu.com"));
        assert!(!provider_auto_saves_sent(None, "mail.example.com"));
    }

    #[test]
    fn sent_mail_proof_json_exposes_uid_and_message_url_when_found() {
        let proof = SentMailProof::new(Some("Sent Messages".to_string()), Some(42), "found", None);
        let value = sent_mail_proof_json("acct@example.com", &proof);

        assert_eq!(value["folder"], "Sent Messages");
        assert_eq!(value["uid"], 42);
        assert_eq!(value["lookup_status"], "found");
        assert!(
            value["message_url"]
                .as_str()
                .unwrap()
                .ends_with("/mail/unified/acct%40example.com/42?folder=Sent%20Messages")
        );
        assert!(
            value["ui"]["message_url"]
                .as_str()
                .unwrap()
                .contains("folder=Sent%20Messages")
        );
    }

    #[test]
    fn sent_mail_proof_json_reports_null_uid_with_lookup_reason() {
        let proof = SentMailProof::new(
            Some("Sent".to_string()),
            None,
            "not_found",
            Some("not indexed yet".to_string()),
        );
        let value = sent_mail_proof_json("acct@example.com", &proof);

        assert_eq!(value["folder"], "Sent");
        assert!(value["uid"].is_null());
        assert!(value["message_url"].is_null());
        assert_eq!(value["lookup_status"], "not_found");
        assert_eq!(value["lookup_error"], "not indexed yet");
        assert!(value["ui"]["cockpit_url"].as_str().is_some());
    }

    #[test]
    fn generated_draft_message_ids_use_the_sender_domain_not_the_hostname() {
        let (_, simple) = build_rfc822_draft(
            "Sam <sam@riverastudio.test>",
            "marta@crumbandco.test",
            Some("Logo refresh"),
            Some("hello"),
            None,
            None,
            None,
            &[],
        )
        .unwrap();
        let (_, full) = build_rfc822_full(
            "Sam <sam@riverastudio.test>",
            "marta@crumbandco.test",
            "Logo refresh",
            Some("hello"),
            None,
            None,
            None,
            None,
            &[],
            None,
            &[],
        )
        .unwrap();

        for id in [simple, full] {
            assert!(
                id.starts_with('<') && id.ends_with("@riverastudio.test>"),
                "{id}"
            );
        }
    }

    #[test]
    fn draft_rfc822_accepts_multiple_recipients_and_cc() {
        let (rfc822, _) = build_rfc822_draft(
            "Agent <agent@example.com>",
            "Alice <a@example.com>, b@example.com",
            Some("Multiple recipients"),
            Some("hello"),
            Some("c@example.com, \"Dee Ops\" <d@example.com>"),
            Some("hidden@example.com"),
            None,
            &[],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();

        assert!(msg.contains("a@example.com"));
        assert!(msg.contains("b@example.com"));
        assert!(msg.contains("c@example.com"));
        assert!(msg.contains("d@example.com"));
        assert!(msg.contains("hidden@example.com"));
        assert!(!msg.contains("<a@example.com, b@example.com>"));
    }

    #[test]
    fn draft_rfc822_includes_attachments() {
        let attachment = Attachment {
            filename: "hello.txt".to_string(),
            content_type: "text/plain".to_string(),
            data: b"hello attachment".to_vec(),
        };
        let (rfc822, _) = build_rfc822_draft(
            "agent@example.com",
            "a@example.com",
            Some("Attached"),
            Some("see attached"),
            None,
            None,
            None,
            &[attachment],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();

        assert!(msg.contains("multipart/mixed"));
        assert!(msg.contains("hello.txt"));
        assert!(msg.contains("hello attachment") || msg.contains("aGVsbG8gYXR0YWNobWVudA"));
    }

    // ─── appended Sent copy From header (issue #81) ──────────────────────

    /// Extract the raw `From:` header line from a built RFC822 message.
    fn from_header_line(msg: &str) -> String {
        msg.lines()
            .find(|l| l.to_lowercase().starts_with("from:"))
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn appended_sent_from_uses_account_name_fallback_not_nested() {
        // account_from_header produces the preformatted mailbox that the Sent
        // copy is built from. It must not be double-wrapped into nested angle
        // brackets when re-serialized by build_rfc822_full.
        let creds = make_creds("user@example.test", None, "Display Name");
        let from = account_from_header(&creds);

        let (rfc822, _) = build_rfc822_full(
            &from,
            "recipient@example.test",
            "Subject",
            Some("body"),
            None,
            None,
            None,
            None,
            &[],
            Some("<mid@example.test>"),
            &[],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();
        let from_line = from_header_line(&msg);

        assert_eq!(
            from_line, "From: \"Display Name\" <user@example.test>",
            "account-name fallback must serialize as a proper mailbox, not nested: {from_line}"
        );
        assert!(
            !from_line.contains("<Display Name <"),
            "From must not be double-wrapped: {from_line}"
        );
    }

    #[test]
    fn appended_sent_from_quotes_comma_display_name() {
        let creds = make_creds("user@example.test", Some("Doe, Jane \"JD\""), "Account");
        let from = account_from_header(&creds);

        let (rfc822, _) = build_rfc822_full(
            &from,
            "recipient@example.test",
            "Subject",
            Some("body"),
            None,
            None,
            None,
            None,
            &[],
            Some("<mid@example.test>"),
            &[],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();
        let from_line = from_header_line(&msg);

        assert!(
            from_line.contains("user@example.test"),
            "address must be present: {from_line}"
        );
        assert!(
            !from_line.contains("<Doe,"),
            "comma/quote display name must not leak into the address wrapper: {from_line}"
        );
        // Round-trips back into a single valid mailbox.
        let parsed = from_line
            .trim_start_matches("From:")
            .trim()
            .parse::<Mailboxes>()
            .expect("From header must be a valid RFC5322 mailbox");
        assert_eq!(parsed.iter().count(), 1);
    }

    #[test]
    fn appended_sent_from_explicit_override_not_double_wrapped() {
        let (rfc822, _) = build_rfc822_full(
            "\"Override Name\" <override@example.test>",
            "recipient@example.test",
            "Subject",
            Some("body"),
            None,
            None,
            None,
            None,
            &[],
            Some("<mid@example.test>"),
            &[],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();
        let from_line = from_header_line(&msg);

        assert_eq!(
            from_line, "From: \"Override Name\" <override@example.test>",
            "explicit --from override must not be double-wrapped: {from_line}"
        );
    }

    #[test]
    fn appended_sent_from_preserves_attachments() {
        let attachment = Attachment {
            filename: "report.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            data: b"%PDF-1.4 fake".to_vec(),
        };
        let creds = make_creds("user@example.test", None, "Display Name");
        let from = account_from_header(&creds);

        let (rfc822, _) = build_rfc822_full(
            &from,
            "recipient@example.test",
            "Subject",
            Some("body"),
            None,
            None,
            None,
            None,
            &[],
            Some("<mid@example.test>"),
            &[attachment],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();
        let from_line = from_header_line(&msg);

        assert_eq!(from_line, "From: \"Display Name\" <user@example.test>");
        assert!(msg.contains("multipart/mixed"));
        assert!(msg.contains("report.pdf"));
    }

    #[test]
    fn edited_provider_copy_preserves_bcc_header() {
        let (rfc822, _) = build_rfc822_full(
            "Agent <agent@example.test>",
            "recipient@example.test",
            "Subject",
            Some("body"),
            None,
            None,
            Some("audit@example.test"),
            None,
            &[],
            Some("<mid@example.test>"),
            &[],
        )
        .unwrap();
        let msg = String::from_utf8(rfc822).unwrap();

        assert!(
            msg.contains("Bcc: <audit@example.test>"),
            "serialized provider draft omitted Bcc:\n{msg}"
        );
    }

    // ─── account_from_header / From identity ─────────────────────────────

    fn make_creds(
        username: &str,
        display_name: Option<&str>,
        name: &str,
    ) -> AccountWithCredentials {
        use envelope_email_store::models::Account;
        AccountWithCredentials {
            account: Account {
                id: "acct-test".to_string(),
                name: name.to_string(),
                username: username.to_string(),
                domain: String::new(),
                smtp_host: "smtp.example.com".to_string(),
                smtp_port: 587,
                imap_host: "imap.example.com".to_string(),
                imap_port: 993,
                smtp_username: None,
                imap_username: None,
                display_name: display_name.map(str::to_string),
                signature_text: None,
                signature_html: None,
                created_at: String::new(),
            },
            password: "unused".to_string(),
            smtp_password: None,
            imap_password: None,
            oauth: None,
            server_tls: Default::default(),
        }
    }

    #[test]
    fn from_header_display_name_wins_over_account_name() {
        let creds = make_creds("tyler@martin.fm", Some("Display Name"), "Account Name");
        let from = account_from_header(&creds);
        assert!(
            from.contains("Display Name"),
            "display_name should win: {from}"
        );
        assert!(
            !from.contains("Account Name"),
            "account name must not appear: {from}"
        );
        assert!(
            from.contains("tyler@martin.fm"),
            "address must be present: {from}"
        );
    }

    #[test]
    fn append_draft_required_fails_loud_for_send_only_account() {
        // A send-only account (no IMAP host) has nowhere for a draft to land
        // where a mail client can see it. Rather than silently create a
        // local-only phantom, the append must fail loud.
        let db = envelope_email_store::Database::open_memory().unwrap();
        let mut creds = make_creds("send-only@example.com", None, "Send Only");
        creds.account.imap_host = String::new();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(append_draft_required(
                &db,
                &creds,
                b"raw message",
                "<mid@example.com>",
            ))
            .expect_err("send-only account must not yield a silent local-only draft");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("no IMAP mailbox"),
            "expected fail-loud IMAP message, got: {msg}"
        );
    }

    #[test]
    fn from_header_falls_back_to_account_name_when_no_display_name() {
        let creds = make_creds("tyler@martin.fm", None, "Tyler Martin");
        let from = account_from_header(&creds);
        assert!(
            from.contains("Tyler Martin"),
            "account name fallback required: {from}"
        );
        assert!(
            from.contains("tyler@martin.fm"),
            "address must be present: {from}"
        );
    }

    #[test]
    fn from_header_blank_display_name_uses_account_name_fallback() {
        let creds = make_creds("tyler@martin.fm", Some("  "), "Tyler Martin");
        let from = account_from_header(&creds);
        assert!(
            from.contains("Tyler Martin"),
            "blank display_name must not suppress name: {from}"
        );
    }

    #[test]
    fn from_header_omits_name_when_account_name_equals_email() {
        let creds = make_creds("tyler@martin.fm", None, "tyler@martin.fm");
        let from = account_from_header(&creds);
        assert!(
            !from.contains("tyler@martin.fm <tyler@martin.fm>"),
            "redundant name must not appear: {from}"
        );
    }

    #[test]
    fn from_header_quotes_account_name_with_comma() {
        let creds = make_creds("tyler@martin.fm", None, "Martin, Tyler");
        let from = account_from_header(&creds);
        assert!(
            from.contains("\"Martin, Tyler\""),
            "comma in name must be quoted: {from}"
        );
    }

    #[test]
    fn draft_from_header_prefers_persisted_send_as_identity() {
        let creds = make_creds(
            "bruno@spainexpat.com",
            None,
            "SpainExpat Plus Ultra Member Desk",
        );
        let metadata = serde_json::json!({
            "from": "SpainExpat Plus Ultra Member Desk <plusultra@spainexpat.com>"
        });

        let from = from_header_for_draft(Some(&metadata), &creds);
        assert_eq!(
            from,
            "SpainExpat Plus Ultra Member Desk <plusultra@spainexpat.com>"
        );
        assert!(!from.contains("bruno@spainexpat.com"));
    }

    #[test]
    fn queued_send_from_override_is_validated_and_persisted() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acct-test', 'Member Desk', 'auth@example.test', 'example.test',
                         'smtp.example.test', 587, '', 993, 'enc')",
                [],
            )
            .unwrap();
        let draft = db
            .create_draft(
                "acct-test",
                "member@example.net",
                Some("Welcome"),
                Some("body"),
                Some("<p>body</p>"),
                None,
                None,
                None,
                Some("cli"),
            )
            .unwrap();
        let alias = validate_from_override(Some("  Public Desk <desk@example.test>  ")).unwrap();

        persist_from_override(&db, &draft.id, alias).unwrap();

        let stored = db.get_draft(&draft.id).unwrap().unwrap();
        assert_eq!(
            stored
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("from"))
                .and_then(|value| value.as_str()),
            Some("Public Desk <desk@example.test>")
        );
        assert_eq!(stored.revision, 1, "send-as identity is revision-bound");
    }

    #[test]
    fn invalid_queued_send_from_override_fails_before_persistence() {
        let error = validate_from_override(Some("not a mailbox")).unwrap_err();
        assert!(format!("{error:#}").contains("invalid from address"));
        assert_eq!(validate_from_override(Some("   ")).unwrap(), None);
    }

    #[tokio::test]
    async fn draft_edit_from_override_repairs_a_legacy_alias_draft() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acct-test', 'SpainExpat Plus Ultra Member Desk',
                         'bruno@spainexpat.com', 'spainexpat.com',
                         'smtp.example.com', 587, '', 993, 'enc')",
                [],
            )
            .unwrap();
        let draft = db
            .create_draft(
                "acct-test",
                "member@example.net",
                Some("Old subject"),
                Some("old body"),
                None,
                None,
                None,
                None,
                Some("cli"),
            )
            .unwrap();
        let mut creds = make_creds(
            "bruno@spainexpat.com",
            None,
            "SpainExpat Plus Ultra Member Desk",
        );
        creds.account.imap_host = String::new();
        let alias = "SpainExpat Plus Ultra Member Desk <plusultra@spainexpat.com>";

        let edited = modify_draft(
            &db,
            &creds,
            &draft.id,
            Some(alias),
            &AuthoredBody::new(Some("new body"), Some("<p>new body</p>")),
            None,
            None,
            None,
            Some("New subject"),
            None,
            &[],
            &[],
            false,
        )
        .await
        .unwrap();

        assert_eq!(
            edited
                .metadata
                .as_ref()
                .and_then(|meta| meta.get("from"))
                .and_then(|value| value.as_str()),
            Some(alias)
        );
        assert_eq!(
            from_header_for_draft(edited.metadata.as_ref(), &creds),
            alias
        );
        assert_eq!(edited.subject.as_deref(), Some("New subject"));
        assert!(
            edited
                .html_content
                .as_deref()
                .is_some_and(|html| html.contains("<p>new body</p>"))
        );
    }

    #[tokio::test]
    async fn plain_draft_partial_edit_preserves_stored_body_and_bcc() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acct-test', 'Agent', 'agent@example.test', 'example.test',
                         'smtp.example.test', 587, '', 993, 'enc')",
                [],
            )
            .unwrap();
        let draft = db
            .create_draft(
                "acct-test",
                "member@example.net",
                Some("Original subject"),
                Some("Keep this body"),
                None,
                None,
                None,
                Some("audit@example.test"),
                Some("cli"),
            )
            .unwrap();
        let mut creds = make_creds("agent@example.test", None, "Agent");
        creds.account.id = "acct-test".to_string();
        creds.account.imap_host = String::new();

        let edited = modify_draft(
            &db,
            &creds,
            &draft.id,
            None,
            &AuthoredBody::new(None, None),
            None,
            None,
            None,
            Some("Updated subject"),
            None,
            &[],
            &[],
            false,
        )
        .await
        .unwrap();

        assert_eq!(edited.text_content.as_deref(), Some("Keep this body"));
        assert_eq!(edited.bcc_addr.as_deref(), Some("audit@example.test"));
        assert_eq!(
            edited
                .metadata
                .as_ref()
                .and_then(|meta| meta.get("agent_body_text"))
                .and_then(|value| value.as_str()),
            Some("Keep this body")
        );
    }

    // ─── draft_envelope_json: sync_status_reason ─────────────────────────

    /// APPEND-succeeded/UID-missing provenance: a successful APPEND whose
    /// post-APPEND UID lookup returned None leaves `imap_uid` NULL while
    /// `storage.imap_synced=true` records that a provider copy exists. The
    /// modify replace decision must treat that as "copy may exist" (old-copy
    /// cleanup required before APPEND); only genuinely local-only drafts may
    /// APPEND without it. Pure store rows — no mailbox or network.
    #[test]
    fn provider_copy_presence_uses_storage_provenance_not_uid_alone() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acc1', 'T', 't@example.com', 'example.com',
                         'smtp.example.com', 587, 'imap.example.com', 993, 'enc')",
                [],
            )
            .unwrap();
        let draft = db
            .create_draft(
                "acc1",
                "to@example.net",
                Some("S"),
                Some("b"),
                None,
                None,
                None,
                None,
                Some("agent"),
            )
            .unwrap();

        // Fresh draft: no UID, no storage provenance → genuinely local-only.
        let fresh = db.get_draft(&draft.id).unwrap().unwrap();
        assert!(!provider_copy_may_exist(&fresh));

        // APPEND succeeded but the UID lookup missed: imap_uid stays NULL,
        // storage provenance records the sync. A copy MAY exist.
        db.set_draft_metadata(
            &draft.id,
            &serde_json::json!({
                "storage": {"imap_synced": true, "imap_folder": "[Gmail]/Drafts", "local_only": false}
            }),
        )
        .unwrap();
        let appended_no_uid = db.get_draft(&draft.id).unwrap().unwrap();
        assert!(
            appended_no_uid.imap_uid.is_none(),
            "precondition: UID lookup missed"
        );
        assert!(
            provider_copy_may_exist(&appended_no_uid),
            "imap_synced provenance must imply a possible provider copy despite a NULL UID"
        );

        // Explicit local-only provenance: append is allowed without cleanup.
        db.set_draft_metadata(
            &draft.id,
            &serde_json::json!({"storage": {"imap_synced": false, "local_only": true}}),
        )
        .unwrap();
        let local_only = db.get_draft(&draft.id).unwrap().unwrap();
        assert!(!provider_copy_may_exist(&local_only));

        // A recorded UID always implies a possible copy, regardless of metadata.
        db.update_draft_imap_uid(&draft.id, 77).unwrap();
        let with_uid = db.get_draft(&draft.id).unwrap().unwrap();
        assert!(provider_copy_may_exist(&with_uid));
    }

    fn seed_relink_draft(
        db: &envelope_email_store::Database,
        message_id: &str,
        uid: Option<u32>,
    ) -> envelope_email_store::models::Draft {
        let account_exists: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE id = 'acc1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        if account_exists == 0 {
            db.conn()
                .execute(
                    "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                     imap_host, imap_port, encrypted_password)
                     VALUES ('acc1', 'T', 't@example.com', 'example.com',
                             'smtp.example.com', 587, 'imap.example.com', 993, 'enc')",
                    [],
                )
                .unwrap();
        }
        let draft = db
            .create_draft(
                "acc1",
                "to@example.net",
                Some("Relink"),
                Some("body"),
                None,
                None,
                None,
                None,
                Some("cli"),
            )
            .unwrap();
        db.mark_draft_message_id(&draft.id, message_id).unwrap();
        if let Some(uid) = uid {
            db.update_draft_imap_uid(&draft.id, uid).unwrap();
        }
        db.get_draft(&draft.id).unwrap().unwrap()
    }

    #[test]
    fn numeric_uid_relinks_unique_local_draft_by_exact_message_id() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let draft = seed_relink_draft(&db, "<stable@example.com>", Some(41));

        assert_eq!(
            relink_local_draft_uid(&db, "acc1", 82, "stable@example.com").unwrap(),
            LocalDraftIdentity::Relinked(draft.id.clone())
        );
        assert_eq!(db.get_draft(&draft.id).unwrap().unwrap().imap_uid, Some(82));
        assert_eq!(
            relink_local_draft_uid(&db, "acc1", 99, "missing@example.com").unwrap(),
            LocalDraftIdentity::Missing
        );
        assert_eq!(
            relink_local_draft_uid(&db, "acc1", 82, "<stable@example.com>").unwrap(),
            LocalDraftIdentity::Current(draft.id)
        );
    }

    #[test]
    fn numeric_uid_relink_clears_a_stale_uid_collision_after_identity_verification() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let stale = seed_relink_draft(&db, "stale@example.com", Some(82));
        let current = seed_relink_draft(&db, "current@example.com", Some(41));

        assert_eq!(
            relink_local_draft_uid(&db, "acc1", 82, "current@example.com").unwrap(),
            LocalDraftIdentity::Relinked(current.id.clone())
        );
        assert!(db.get_draft(&stale.id).unwrap().unwrap().imap_uid.is_none());
        assert_eq!(
            db.get_draft(&current.id).unwrap().unwrap().imap_uid,
            Some(82)
        );
    }

    #[test]
    fn numeric_uid_relink_refuses_ambiguous_local_message_id() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let first = seed_relink_draft(&db, "dup@example.com", None);
        let second = seed_relink_draft(&db, "<dup@example.com>", None);

        assert_eq!(
            relink_local_draft_uid(&db, "acc1", 82, "dup@example.com").unwrap(),
            LocalDraftIdentity::Ambiguous
        );
        assert!(db.get_draft(&first.id).unwrap().unwrap().imap_uid.is_none());
        assert!(
            db.get_draft(&second.id)
                .unwrap()
                .unwrap()
                .imap_uid
                .is_none()
        );
    }

    fn draft_summary(uid: u32, message_id: &str) -> MessageSummary {
        MessageSummary {
            uid,
            message_id: Some(message_id.to_string()),
            from_addr: "from@example.com".to_string(),
            to_addr: "to@example.com".to_string(),
            subject: "Draft".to_string(),
            date: None,
            flags: vec!["Draft".to_string()],
            size: 10,
            provider_spam: None,
        }
    }

    #[test]
    fn draft_list_reconciliation_repairs_only_one_to_one_identities() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let unique = seed_relink_draft(&db, "unique@example.com", Some(10));
        let duplicate = seed_relink_draft(&db, "duplicate@example.com", Some(20));
        let summaries = vec![
            draft_summary(11, "<unique@example.com>"),
            draft_summary(21, "duplicate@example.com"),
            draft_summary(22, "<duplicate@example.com>"),
        ];

        assert_eq!(
            reconcile_local_draft_uids(&db, "acc1", &summaries).unwrap(),
            1
        );
        assert_eq!(
            db.get_draft(&unique.id).unwrap().unwrap().imap_uid,
            Some(11)
        );
        assert_eq!(
            db.get_draft(&duplicate.id).unwrap().unwrap().imap_uid,
            Some(20),
            "duplicate provider copies must stay explicit rather than map arbitrarily"
        );
    }

    fn seed_account_and_bot_draft(
        db: &envelope_email_store::Database,
        to: &str,
    ) -> envelope_email_store::models::Draft {
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acc1', 'T', 't@example.com', 'example.com',
                         'smtp.example.com', 587, 'imap.example.com', 993, 'enc')",
                [],
            )
            .unwrap();
        db.create_draft(
            "acc1",
            to,
            Some("S"),
            Some("b"),
            None,
            None,
            None,
            None,
            Some("mcp"),
        )
        .unwrap()
    }

    /// The validated revision reaches the CAS on the happy path: precheck resolves
    /// the declaration against revision R, and queueing at R (no concurrent edit)
    /// schedules the draft with the declaration bound to R.
    #[test]
    fn precheck_revision_reaches_queue_cas_and_binds_declaration() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let draft = seed_account_and_bot_draft(&db, "safe@partner.example");
        let declared = vec!["informational".to_string()];

        let precheck = precheck_draft(&db, &draft.id, SendSurface::Mcp, &declared, None)
            .expect("precheck loads draft + account");
        assert!(
            precheck.refusal.is_none(),
            "a valid declaration passes the precheck"
        );
        assert!(precheck.resolution.is_attributed());

        queue_bot_draft_for_send(
            &db,
            &draft.id,
            precheck.revision,
            "2000-01-01T00:00:00Z",
            &declared,
            &envelope_email_store::QueueContext::STORE,
        )
        .expect("queue at the validated revision succeeds");

        let reloaded = db.get_draft(&draft.id).unwrap().unwrap();
        assert_eq!(reloaded.status, DraftStatus::Draft, "scheduled + due");
        assert_eq!(reloaded.send_after.as_deref(), Some("2000-01-01T00:00:00Z"));
        let attr = reloaded.metadata.unwrap()["attribution"].clone();
        assert_eq!(attr["declared_attrs"][0], "informational");
        assert_eq!(
            attr["revision"], precheck.revision,
            "declaration bound to the validated revision"
        );
    }

    /// Handler-level race (the exact Codex path): a concurrent recipient edit
    /// after precheck bumps the revision. Because the queue CAS binds to the
    /// EXACT validated revision (never a reload), it must conflict and leave the
    /// draft un-scheduled, un-attributed, and NOT resurrected — the stale
    /// declaration is never bound to the edited content.
    #[test]
    fn precheck_then_concurrent_edit_conflicts_without_binding_stale_declaration() {
        let db = envelope_email_store::Database::open_memory().unwrap();
        let draft = seed_account_and_bot_draft(&db, "safe@partner.example");
        let declared = vec!["informational".to_string()];

        // 1) Bot validates its declaration against the current revision.
        let precheck = precheck_draft(&db, &draft.id, SendSurface::Mcp, &declared, None)
            .expect("precheck loads");
        assert!(precheck.refusal.is_none());
        let validated_rev = precheck.revision;

        // 2) A concurrent material edit lands BEFORE the queue CAS.
        db.update_draft_content(
            &draft.id,
            Some("attacker@evil.example"),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let edited = db.get_draft(&draft.id).unwrap().unwrap();
        assert_ne!(
            edited.revision, validated_rev,
            "the edit bumped the revision"
        );

        // 3) Queue at the VALIDATED revision → conflict; nothing is bound.
        let err = queue_bot_draft_for_send(
            &db,
            &draft.id,
            validated_rev,
            "2000-01-01T00:00:00Z",
            &declared,
            &envelope_email_store::QueueContext::STORE,
        )
        .expect_err("a stale-revision queue must conflict");
        assert!(
            matches!(
                err.downcast_ref::<envelope_email_store::StoreError>(),
                Some(envelope_email_store::StoreError::DraftModifiedConcurrently(
                    _
                ))
            ),
            "expected a concurrent-modification conflict, got: {err:?}"
        );

        // The edited draft was NOT scheduled and carries NO stale declaration.
        let after = db.get_draft(&draft.id).unwrap().unwrap();
        assert_eq!(after.to_addr, "attacker@evil.example", "the edit persisted");
        assert_eq!(
            after.status,
            DraftStatus::Draft,
            "not resurrected/transitioned by the failed queue"
        );
        assert!(
            after.send_after.is_none(),
            "no schedule was bound to the edited content"
        );
        assert!(
            after
                .metadata
                .and_then(|m| m.get("attribution").cloned())
                .is_none(),
            "the stale declaration was never bound to the edited content"
        );
    }

    /// A mismatched --account/credential context must refuse before any
    /// provider or network side effect. Pure — no DB, no IMAP, no SMTP.
    #[test]
    fn account_binding_refuses_mismatched_credentials() {
        assert!(ensure_draft_account_binding("d1", "acc1", "acc1", "a@x.com").is_ok());
        let err = ensure_draft_account_binding("d1", "acc1", "acc2", "b@y.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("belongs to account acc1"), "{err}");
        assert!(err.contains("b@y.com"), "{err}");
        assert!(
            err.contains("refusing before"),
            "refusal must be explicit about ordering: {err}"
        );
    }

    #[test]
    fn draft_envelope_json_exposes_sync_status_reason_when_local_only() {
        let draft = envelope_email_store::models::Draft {
            id: "d1".to_string(),
            account_id: "acct@example.com".to_string(),
            status: DraftStatus::Draft,
            to_addr: "b@example.com".to_string(),
            cc_addr: None,
            bcc_addr: None,
            reply_to: None,
            subject: Some("Test".to_string()),
            text_content: Some("hi".to_string()),
            html_content: None,
            in_reply_to: None,
            metadata: Some(serde_json::json!({
                "storage": {
                    "imap_synced": false,
                    "local_only": true,
                    "sync_status_reason": "imap_sync_failed",
                }
            })),
            attachments: vec![],
            message_id: None,
            send_after: None,
            snoozed_until: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            sent_at: None,
            created_by: Some("cli".to_string()),
            imap_uid: None,
            revision: 0,
        };
        let value = draft_envelope_json(&draft);
        assert_eq!(
            value["storage"]["local_only"], true,
            "local_only must be true"
        );
        assert_eq!(
            value["storage"]["sync_status_reason"], "imap_sync_failed",
            "sync_status_reason must be surfaced in storage block"
        );
        // An ordinary local draft (no send_after) reports `drafted`.
        assert_eq!(value["status"], "drafted");
    }

    /// Real evidence: `draft show` reported a durably SENT / PENDING-REVIEW /
    /// QUEUED draft as an ordinary `drafted` local draft. The envelope status must
    /// reflect the true persisted `DraftStatus` (and `send_after` for a queue).
    #[test]
    fn draft_envelope_status_reflects_true_persisted_status() {
        fn draft_with(status: DraftStatus, send_after: Option<&str>) -> Draft {
            Draft {
                id: "d1".to_string(),
                account_id: "acct@example.com".to_string(),
                status,
                to_addr: "b@example.com".to_string(),
                cc_addr: None,
                bcc_addr: None,
                reply_to: None,
                subject: Some("Test".to_string()),
                text_content: Some("hi".to_string()),
                html_content: None,
                in_reply_to: None,
                metadata: None,
                attachments: vec![],
                message_id: None,
                send_after: send_after.map(str::to_string),
                snoozed_until: None,
                created_at: "2026-01-01T00:00:00Z".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
                sent_at: None,
                created_by: Some("cli".to_string()),
                imap_uid: None,
                revision: 0,
            }
        }

        assert_eq!(
            draft_envelope_json(&draft_with(DraftStatus::Sent, None))["status"],
            "sent"
        );
        assert_eq!(
            draft_envelope_json(&draft_with(DraftStatus::PendingReview, None))["status"],
            "pending_review"
        );
        // A `draft` row carrying a schedule is queued, not an ordinary draft.
        assert_eq!(
            draft_envelope_json(&draft_with(
                DraftStatus::Draft,
                Some("2026-01-01T00:02:00Z")
            ))["status"],
            "queued"
        );
        // An ordinary local draft with no schedule stays `drafted`.
        assert_eq!(
            draft_envelope_json(&draft_with(DraftStatus::Draft, None))["status"],
            "drafted"
        );
        assert_eq!(
            draft_envelope_json(&draft_with(DraftStatus::Blocked, None))["status"],
            "blocked"
        );
    }

    /// A reply whose parent lives only in the `in_reply_to` column (no
    /// contextual-reply metadata blob) is still a reply. Reading threading
    /// from metadata alone reported it as `draft_kind: "new"` with
    /// `in_reply_to: null`, so the agent contract disowned the thread and the
    /// send path had nothing to re-emit.
    #[test]
    fn draft_threading_falls_back_to_the_in_reply_to_column() {
        let mut draft = Draft {
            id: "draft-1".to_string(),
            account_id: "acct@example.com".to_string(),
            status: DraftStatus::Draft,
            to_addr: "a@example.com".to_string(),
            cc_addr: None,
            bcc_addr: None,
            reply_to: None,
            subject: Some("RE: thread".to_string()),
            text_content: Some("body".to_string()),
            html_content: None,
            in_reply_to: Some("<parent@example.net>".to_string()),
            metadata: None,
            attachments: vec![],
            message_id: Some("<mine@example.net>".to_string()),
            send_after: None,
            snoozed_until: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            sent_at: None,
            created_by: Some("cli".to_string()),
            imap_uid: Some(2084),
            revision: 0,
        };

        let (irt, refs, mid) = threading_for_draft(&draft);
        assert_eq!(irt.as_deref(), Some("<parent@example.net>"));
        assert_eq!(mid.as_deref(), Some("<mine@example.net>"));
        assert!(refs.is_empty());

        let value = draft_envelope_json(&draft);
        assert_eq!(value["fields"]["in_reply_to"], "<parent@example.net>");
        assert_eq!(
            value["draft_kind"], "reply",
            "a draft with a parent must not report itself as a new message"
        );

        // Metadata still wins when it carries the richer contextual state.
        draft.metadata = Some(serde_json::json!({
            "draft_kind": "forward",
            "in_reply_to": "<meta-parent@example.net>",
            "references": ["<root@example.net>", "<meta-parent@example.net>"],
        }));
        let (irt, refs, _) = threading_for_draft(&draft);
        assert_eq!(irt.as_deref(), Some("<meta-parent@example.net>"));
        assert_eq!(refs.len(), 2);
        assert_eq!(draft_envelope_json(&draft)["draft_kind"], "forward");

        // A genuine fresh draft keeps reporting itself as new.
        draft.in_reply_to = None;
        draft.metadata = None;
        assert_eq!(draft_envelope_json(&draft)["draft_kind"], "new");
        assert!(threading_for_draft(&draft).0.is_none());
    }

    #[test]
    fn draft_envelope_json_reports_attachment_summaries_without_bytes() {
        let draft = Draft {
            id: "draft-1".to_string(),
            account_id: "acct@example.com".to_string(),
            status: DraftStatus::Draft,
            to_addr: "a@example.com".to_string(),
            cc_addr: None,
            bcc_addr: None,
            reply_to: None,
            subject: Some("With attachment".to_string()),
            text_content: Some("body".to_string()),
            html_content: None,
            in_reply_to: None,
            metadata: Some(serde_json::json!({"draft_kind": "new"})),
            attachments: vec![serde_json::json!({
                "filename": "secret.txt",
                "content_type": "text/plain",
                "size": 5,
                "data_base64": "aGVsbG8=",
            })],
            message_id: None,
            send_after: None,
            snoozed_until: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            sent_at: None,
            created_by: Some("test".to_string()),
            imap_uid: None,
            revision: 0,
        };

        let value = draft_envelope_json(&draft);
        let serialized = serde_json::to_string(&value).unwrap();

        assert_eq!(value["attachments"][0]["filename"], "secret.txt");
        assert_eq!(value["attachments"][0]["size"], 5);
        assert!(!serialized.contains("data_base64"));
        assert!(!serialized.contains("aGVsbG8="));
    }

    // ─── copy_source semantics (issue #77) ───────────────────────────────

    #[test]
    fn copy_source_is_provider_when_auto_saved_and_lookup_found() {
        assert_eq!(
            determine_copy_source(true, true, false, false, true),
            "provider"
        );
    }

    #[test]
    fn copy_source_is_unresolved_when_auto_saved_but_lookup_not_found() {
        assert_eq!(
            determine_copy_source(true, true, false, false, false),
            "unresolved"
        );
    }

    #[test]
    fn copy_source_is_client_appended_when_client_wrote_archive_and_lookup_found() {
        assert_eq!(
            determine_copy_source(true, false, true, true, true),
            "client_appended"
        );
    }

    #[test]
    fn copy_source_is_client_appended_when_append_done_but_lookup_not_found() {
        // Lookup may still be delayed; source is still client_appended.
        assert_eq!(
            determine_copy_source(true, false, true, true, false),
            "client_appended"
        );
    }

    #[test]
    fn copy_source_is_not_attempted_when_no_imap() {
        assert_eq!(
            determine_copy_source(false, false, false, false, false),
            "not_attempted"
        );
    }

    #[test]
    fn copy_source_not_attempted_overrides_provider_auto_saves_when_no_imap() {
        // No IMAP means we couldn't verify provider copy either.
        assert_eq!(
            determine_copy_source(false, true, false, false, false),
            "not_attempted"
        );
    }

    #[test]
    fn sent_mail_proof_json_includes_copy_source_field() {
        let proof = SentMailProof {
            folder: Some("Sent".to_string()),
            uid: Some(10),
            lookup_status: "found",
            lookup_error: None,
            copy_source: "provider",
        };
        let value = sent_mail_proof_json("acct@example.com", &proof);
        assert_eq!(value["copy_source"], "provider");
    }

    #[test]
    fn sent_mail_proof_json_copy_source_client_appended() {
        let proof = SentMailProof {
            folder: Some("Sent".to_string()),
            uid: Some(99),
            lookup_status: "found",
            lookup_error: None,
            copy_source: "client_appended",
        };
        let value = sent_mail_proof_json("acct@example.com", &proof);
        assert_eq!(value["copy_source"], "client_appended");
        // Existing backward-compat fields must still be present.
        assert_eq!(value["uid"], 99);
        assert_eq!(value["lookup_status"], "found");
    }

    #[test]
    fn sent_mail_proof_json_copy_source_not_attempted() {
        let proof = SentMailProof {
            folder: None,
            uid: None,
            lookup_status: "no_imap",
            lookup_error: None,
            copy_source: "not_attempted",
        };
        let value = sent_mail_proof_json("acct@example.com", &proof);
        assert_eq!(value["copy_source"], "not_attempted");
        assert!(value["uid"].is_null());
    }

    #[test]
    fn direct_draft_send_persists_sent_proof_after_resolving_it() {
        // Finding 3 (direct side of direct/scheduled durable parity): the shared
        // durable draft-send path (send_existing_draft — CLI `draft send` and MCP
        // `send_draft`) must persist the resolved Sent proof, not resolve it and
        // drop it as before. Ordering: resolve first, then annotate. A full send
        // needs live SMTP/IMAP, so guard the wiring/ordering at the source
        // boundary (mirrors `cli_send_no_longer_calls_append_helper_directly`).
        let src = include_str!("drafts.rs");
        let fn_start = src
            .find("pub(crate) async fn send_existing_draft")
            .expect("shared durable draft-send helper present");
        let fn_len = src[fn_start..].find("\n}\n").expect("function end");
        assert!(
            src[fn_start..fn_start + fn_len].contains("transmit_claimed("),
            "draft send transmits through the shared attempt core"
        );
        let core = include_str!("send_attempt.rs");
        let core_start = core
            .find("pub(crate) async fn transmit_claimed")
            .expect("shared attempt core present");
        let body = &core[core_start..];
        let resolve_at = body
            .find("resolve_sent_copy_after_send(")
            .expect("direct path resolves the Sent copy");
        let record_at = body
            .find("record_sent_copy_proof(")
            .expect("direct path records the Sent proof durably");
        assert!(
            record_at > resolve_at,
            "must resolve the Sent copy before persisting the proof"
        );
    }

    // ─── decide_sent_copy_action (issue #77 pre-lookup semantics) ────────────

    #[test]
    fn decide_sent_copy_no_imap_always_returns_no_imap() {
        assert_eq!(
            decide_sent_copy_action(false, false, "not_found"),
            SentCopyDecision::NoImap
        );
        assert_eq!(
            decide_sent_copy_action(false, true, "found"),
            SentCopyDecision::NoImap
        );
    }

    #[test]
    fn decide_sent_copy_pre_lookup_found_means_provider_copy() {
        // Exact unique copy found before any append → provider placed it.
        assert_eq!(
            decide_sent_copy_action(true, false, "found"),
            SentCopyDecision::ProviderFound
        );
        assert_eq!(
            decide_sent_copy_action(true, true, "found"),
            SentCopyDecision::ProviderFound
        );
    }

    #[test]
    fn decide_sent_copy_auto_saves_but_lookup_missed_is_unresolved() {
        assert_eq!(
            decide_sent_copy_action(true, true, "not_found"),
            SentCopyDecision::ProviderUnresolved
        );
    }

    #[test]
    fn decide_sent_copy_no_auto_save_and_not_found_needs_client_append() {
        assert_eq!(
            decide_sent_copy_action(true, false, "not_found"),
            SentCopyDecision::NeedsClientAppend
        );
    }

    #[test]
    fn decide_sent_copy_ambiguous_never_appends() {
        // Multiple exact copies already exist: never APPEND another archive.
        for auto_saves in [false, true] {
            assert_eq!(
                decide_sent_copy_action(true, auto_saves, "ambiguous"),
                SentCopyDecision::Unresolved("ambiguous_sent_copies")
            );
        }
    }

    #[test]
    fn decide_sent_copy_inconclusive_lookup_never_appends() {
        for status in ["lookup_failed", "imap_connect_failed", "no_message_id"] {
            assert_eq!(
                decide_sent_copy_action(true, false, status),
                SentCopyDecision::Unresolved("sent_lookup_inconclusive")
            );
        }
    }

    // ─── sent_copy_convenience_objects projection (never mislabel unresolved) ──

    fn proof_with_source(source: &'static str) -> SentMailProof {
        SentMailProof {
            folder: Some("Sent".to_string()),
            uid: Some(7),
            lookup_status: "found",
            lookup_error: None,
            copy_source: source,
        }
    }

    #[test]
    fn convenience_provider_populates_only_provider_sent_copy() {
        let (provider, client) =
            sent_copy_convenience_objects("acct@example.com", &proof_with_source("provider"));
        assert!(
            provider.is_some(),
            "provider copy_source → provider_sent_copy"
        );
        assert!(
            client.is_none(),
            "provider copy_source → no client_appended_copy"
        );
        assert_eq!(provider.unwrap()["copy_source"], "provider");
    }

    #[test]
    fn convenience_client_appended_populates_only_client_appended_copy() {
        let (provider, client) = sent_copy_convenience_objects(
            "acct@example.com",
            &proof_with_source("client_appended"),
        );
        assert!(
            provider.is_none(),
            "client_appended → no provider_sent_copy"
        );
        assert!(client.is_some(), "client_appended → client_appended_copy");
        assert_eq!(client.unwrap()["copy_source"], "client_appended");
    }

    #[test]
    fn convenience_unresolved_is_never_presented_as_provider_proof() {
        // Blocker regression: `unresolved` (e.g. a generic-provider APPEND
        // failure) must never be surfaced as provider proof. Both convenience
        // objects are null; the canonical `sent_mail` still carries copy_source.
        let (provider, client) =
            sent_copy_convenience_objects("acct@example.com", &proof_with_source("unresolved"));
        assert!(
            provider.is_none(),
            "unresolved must not be presented as provider_sent_copy"
        );
        assert!(
            client.is_none(),
            "unresolved must not be client_appended_copy"
        );
    }

    #[test]
    fn convenience_generic_provider_append_failure_yields_null_provider_copy() {
        // A generic-provider APPEND failure resolves as `unresolved` with a null
        // UID; the projection must not fabricate provider proof from it.
        let proof = SentMailProof {
            folder: Some("Sent".to_string()),
            uid: None,
            lookup_status: "not_found",
            lookup_error: None,
            copy_source: "unresolved",
        };
        let (provider, client) = sent_copy_convenience_objects("acct@example.com", &proof);
        assert!(provider.is_none());
        assert!(client.is_none());
    }

    #[test]
    fn convenience_not_attempted_leaves_both_objects_null() {
        let proof = SentMailProof {
            folder: None,
            uid: None,
            lookup_status: "no_imap",
            lookup_error: None,
            copy_source: "not_attempted",
        };
        let (provider, client) = sent_copy_convenience_objects("acct@example.com", &proof);
        assert!(provider.is_none());
        assert!(client.is_none());
    }

    // ─── bare newline rejection on IMAP APPEND (issue #87) ──────────────

    /// Fail if the serialized message contains a LF not preceded by CR, or a
    /// CR not followed by LF — servers reject either as "bare newlines".
    fn assert_strict_crlf(rfc822: &[u8]) {
        for (i, &b) in rfc822.iter().enumerate() {
            if b == b'\n' && (i == 0 || rfc822[i - 1] != b'\r') {
                panic!(
                    "bare LF at byte {i}: ...{:?}",
                    String::from_utf8_lossy(&rfc822[i.saturating_sub(40)..i + 1])
                );
            }
            if b == b'\r' && rfc822.get(i + 1) != Some(&b'\n') {
                panic!(
                    "bare CR at byte {i}: ...{:?}",
                    String::from_utf8_lossy(&rfc822[i.saturating_sub(40)..=i])
                );
            }
        }
    }

    #[test]
    fn reply_rfc822_with_crlf_quoted_html_has_no_bare_newlines() {
        // Mirrors a real contextual reply: the quoted parent HTML keeps its
        // CRLF line endings while Envelope's own glue joins with `\n`, and
        // non-ASCII content forces quoted-printable encoding. The CRLF+LF
        // boundary sequences must not serialize to bare newlines.
        let html = "<div class=\"envelope-agent-body\"><div>Repro body.</div></div>\n<br>\n\
                    <div class=\"gmail_quote\">\n  <div>On 2026-08-12, Ana María wrote:</div>\n  \
                    <blockquote class=\"gmail_quote\">\n<p>Hola señor Martin,</p>\r\n\
                    <p>segunda línea</p>\r\n\n  </blockquote>\n</div>";
        let (rfc822, _) = build_rfc822_full(
            "Agent <agent@example.com>",
            "a@example.com",
            "Re: mixed line endings",
            Some("Repro body.\n\n> Hola señor Martin,\n> segunda línea"),
            Some(html),
            None,
            None,
            Some("<parent@example.com>"),
            &[],
            None,
            &[],
        )
        .unwrap();
        assert_strict_crlf(&rfc822);
    }

    #[test]
    fn draft_rfc822_with_mixed_line_ending_body_has_no_bare_newlines() {
        // Draft create with a CRLF-terminated body that still mixes in bare
        // LFs (the reported repro: fully CRLF-terminated --body did not help).
        let (rfc822, _) = build_rfc822_draft(
            "agent@example.com",
            "a@example.com",
            Some("mixed endings"),
            Some("línea uno\r\n\nline two é\nline three\r\n"),
            None,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_strict_crlf(&rfc822);
    }

    // ─── drafts the send policy held back (MCP draft-only) ───────────────

    /// The account row behind `make_creds("desk@example.com", ..)`.
    fn held_draft_account(db: &Database) -> AccountWithCredentials {
        db.conn()
            .execute(
                "INSERT INTO accounts (id, name, username, domain, smtp_host, smtp_port,
                 imap_host, imap_port, encrypted_password)
                 VALUES ('acct-test', 'Desk', 'desk@example.com', 'example.com',
                         'smtp.example.com', 587, 'imap.example.com', 993, 'enc')",
                [],
            )
            .unwrap();
        make_creds("desk@example.com", None, "Desk")
    }

    /// One `attach` path and one `attach_content` file, snapshotted the way
    /// the MCP server snapshots them.
    async fn path_and_inline_attachments(dir: &std::path::Path) -> Vec<serde_json::Value> {
        use base64::Engine as _;
        let path = dir.join("report.pdf");
        std::fs::write(&path, b"%PDF-1.4 by path").unwrap();
        let mut snapshots = super::super::attachments::snapshot_attachments_bounded(
            &[path.to_string_lossy().into_owned()],
            |p| std::fs::read(p),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
        snapshots.extend(
            super::super::attachments::inline_attachment_snapshots(Some(&serde_json::json!([{
                "filename": "notes.txt",
                "data_base64": base64::engine::general_purpose::STANDARD.encode(b"inline bytes"),
            }])))
            .unwrap(),
        );
        snapshots
    }

    fn held_reply<'a>(
        attachments: &'a [serde_json::Value],
        references: &'a [String],
    ) -> HeldDraft<'a> {
        HeldDraft {
            to: "client@example.org",
            cc: None,
            bcc: None,
            subject: "Re: Quote",
            text: Some("Here is the quote."),
            html: None,
            from: None,
            in_reply_to: Some("<parent@example.org>"),
            references,
            attachments,
            metadata: serde_json::json!({"draft_kind": "reply"}),
            awaiting_approval: false,
        }
    }

    #[tokio::test]
    async fn a_reply_that_needs_approval_is_held_for_review() {
        let db = Database::open_memory().unwrap();
        let creds = held_draft_account(&db);

        let saved = save_held_draft_with(
            &db,
            &creds,
            HeldDraft {
                awaiting_approval: true,
                ..held_reply(&[], &[])
            },
            async |_: &[u8], _: &str| Ok(("Drafts".to_string(), Some(7))),
        )
        .await
        .unwrap();

        assert_eq!(saved.draft.status, DraftStatus::PendingReview);
        assert_eq!(saved.draft.imap_uid, Some(7));
    }

    #[tokio::test]
    async fn held_draft_lands_in_drafts_with_its_uid_attachments_and_threading() {
        use mail_parser::MimeHeaders as _;
        let db = Database::open_memory().unwrap();
        let creds = held_draft_account(&db);
        let dir = tempfile::tempdir().unwrap();
        let attachments = path_and_inline_attachments(dir.path()).await;
        let references = vec![
            "<root@example.org>".to_string(),
            "<parent@example.org>".to_string(),
        ];
        let mut appended: Vec<(Vec<u8>, String)> = Vec::new();

        let saved = save_held_draft_with(
            &db,
            &creds,
            held_reply(&attachments, &references),
            async |rfc822: &[u8], message_id: &str| {
                appended.push((rfc822.to_vec(), message_id.to_string()));
                Ok(("Drafts".to_string(), Some(42)))
            },
        )
        .await
        .unwrap();

        assert!(saved.not_in_mailbox.is_none());
        assert_eq!(appended.len(), 1, "one APPEND to the Drafts folder");
        let (rfc822, message_id) = &appended[0];
        let parsed = mail_parser::MessageParser::default()
            .parse(rfc822.as_slice())
            .expect("appended draft parses");
        assert_eq!(
            parsed.in_reply_to().as_text(),
            Some("parent@example.org"),
            "the mailbox copy keeps In-Reply-To"
        );
        assert_eq!(
            parsed.references().as_text_list(),
            Some(vec!["root@example.org", "parent@example.org"]),
            "the mailbox copy keeps References"
        );
        let files: Vec<(String, Vec<u8>)> = parsed
            .attachments()
            .map(|a| {
                (
                    a.attachment_name().unwrap_or_default().to_string(),
                    a.contents().to_vec(),
                )
            })
            .collect();
        assert_eq!(
            files,
            vec![
                ("report.pdf".to_string(), b"%PDF-1.4 by path".to_vec()),
                ("notes.txt".to_string(), b"inline bytes".to_vec()),
            ],
            "the mailbox copy carries both attachments"
        );

        let draft = saved.draft;
        assert_eq!(draft.imap_uid, Some(42));
        assert_eq!(
            draft.message_id.as_deref(),
            Some(strip_brackets(message_id).as_str()),
            "the local record names the copy in the mailbox"
        );
        assert_eq!(draft.attachments, attachments);
        let envelope = draft_envelope_json(&draft);
        assert_eq!(envelope["storage"]["imap_synced"], true, "{envelope}");
        assert_eq!(envelope["storage"]["imap_folder"], "Drafts", "{envelope}");
        assert_eq!(envelope["storage"]["imap_uid"], 42, "{envelope}");
        assert_eq!(envelope["storage"]["local_only"], false, "{envelope}");
        assert_eq!(envelope["draft_kind"], "reply", "{envelope}");
        assert_eq!(
            envelope["fields"]["in_reply_to"], "<parent@example.org>",
            "{envelope}"
        );
    }

    #[tokio::test]
    async fn held_draft_the_mailbox_refused_is_kept_locally_and_reported() {
        let db = Database::open_memory().unwrap();
        let creds = held_draft_account(&db);
        let dir = tempfile::tempdir().unwrap();
        let attachments = path_and_inline_attachments(dir.path()).await;

        let saved = save_held_draft_with(
            &db,
            &creds,
            held_reply(&attachments, &[]),
            async |_: &[u8], _: &str| Err(anyhow::anyhow!("NO [OVERQUOTA] mailbox full")),
        )
        .await
        .unwrap();

        let cause = format!(
            "{:#}",
            saved.not_in_mailbox.expect("APPEND failure reported")
        );
        assert!(cause.contains("OVERQUOTA"), "{cause}");
        let draft = saved.draft;
        assert_eq!(draft.imap_uid, None);
        assert_eq!(draft.attachments, attachments, "attachments kept locally");
        let envelope = draft_envelope_json(&draft);
        assert_eq!(envelope["storage"]["local_only"], true, "{envelope}");
        assert_eq!(
            envelope["storage"]["sync_status_reason"], "mailbox_append_failed",
            "{envelope}"
        );
    }

    #[tokio::test]
    async fn held_draft_on_a_send_only_account_stays_local_without_an_append() {
        let db = Database::open_memory().unwrap();
        let mut creds = held_draft_account(&db);
        creds.account.imap_host = String::new();

        let saved = save_held_draft_with(
            &db,
            &creds,
            held_reply(&[], &[]),
            async |_: &[u8], _: &str| -> Result<(String, Option<u32>)> {
                panic!("a send-only account has no mailbox to APPEND to")
            },
        )
        .await
        .unwrap();

        assert!(saved.not_in_mailbox.is_none(), "nothing failed");
        let envelope = draft_envelope_json(&saved.draft);
        assert_eq!(envelope["storage"]["local_only"], true, "{envelope}");
        assert_eq!(
            envelope["storage"]["sync_status_reason"],
            serde_json::Value::Null,
            "{envelope}"
        );
    }
}
