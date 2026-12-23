//! Sending over SMTP: `starttls` (587), `tls` (implicit, 465) or `none` (plaintext, meant for a relay on the same
//! host or compose network). STARTTLS is required, never opportunistic: an attacker in between could otherwise strip
//! it and read the login.

use lettre::message::header::ContentType;
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::MailError;

/// SMTP transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    /// Plaintext. A login goes over it only to a stack-local host, or with [`SmtpConfig::allow_plaintext_login`].
    None,
    /// Upgrade with STARTTLS (required, not opportunistic).
    StartTls,
    /// TLS from the first byte (SMTPS).
    Implicit,
}

impl SmtpTls {
    /// Parse a TLS setting; unset or empty picks by host: `none` for a stack-local host, else `starttls`.
    pub fn parse(value: Option<&str>, host: &str) -> Result<Self, String> {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            None | Some("") => Ok(if is_stack_local(host) { Self::None } else { Self::StartTls }),
            Some("none") => Ok(Self::None),
            Some("starttls") => Ok(Self::StartTls),
            Some("tls") => Ok(Self::Implicit),
            Some(other) => Err(format!("SMTP TLS {other:?}: use starttls, tls or none")),
        }
    }

    /// The usual port for this mode.
    pub fn default_port(self) -> u16 {
        match self {
            Self::None => 1025,
            Self::StartTls => 587,
            Self::Implicit => 465,
        }
    }
}

/// A host on this machine or the compose network: `localhost`, a loopback IP, or a dotless service name
/// (`mailpit`). Only for such hosts is plaintext the default; for others it has to be asked for with [`SmtpTls::None`].
pub fn is_stack_local(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        || (!host.contains('.') && !host.contains(':') && !is_number(host))
}

/// Resolvers read a plain number as an IPv4 address (`134744072` or `0x8080808` is `8.8.8.8`), so it is no name.
fn is_number(host: &str) -> bool {
    host.bytes().all(|b| b.is_ascii_digit()) || host.to_ascii_lowercase().starts_with("0x")
}

/// How to log in.
#[derive(Clone, PartialEq, Eq)]
pub enum SmtpAuth {
    /// No login.
    None,
    /// User and password.
    Password {
        /// User.
        user: String,
        /// Password.
        password: String,
    },
    /// SASL XOAUTH2 with a short-lived access token (Google, Microsoft).
    XOAuth2 {
        /// User.
        user: String,
        /// Access token.
        access_token: String,
    },
}

impl std::fmt::Debug for SmtpAuth {
    // never print secrets, not even in debug logs
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Password { user, .. } => write!(f, "Password({user}, ***)"),
            Self::XOAuth2 { user, .. } => write!(f, "XOAuth2({user}, ***)"),
        }
    }
}

/// Where and how to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Security.
    pub tls: SmtpTls,
    /// Login.
    pub auth: SmtpAuth,
    /// Send the login unencrypted ([`SmtpTls::None`]) to a host that isn't [stack-local](is_stack_local), e.g. over
    /// a VPN. Without it such a connection is refused.
    pub allow_plaintext_login: bool,
}

impl SmtpConfig {
    /// From an `SMTP_URL` as nodemailer reads it: `smtps://user:pass@host:465` (implicit TLS, default port
    /// 465) or `smtp://user:pass@host` (default port 587). User and password are percent-decoded.
    ///
    /// Stricter than nodemailer: `smtp://` to a remote host requires STARTTLS instead of trying it.
    pub fn from_url(input: &str) -> Result<Self, String> {
        let url = url::Url::parse(input).map_err(|_| "SMTP_URL is not a URL (smtp://… or smtps://…)".to_string())?;
        let host = url.host_str().filter(|h| !h.is_empty()).ok_or("SMTP_URL has no host")?.to_string();
        let tls = match url.scheme() {
            "smtps" => SmtpTls::Implicit,
            "smtp" => SmtpTls::parse(None, &host)?,
            other => return Err(format!("SMTP_URL: scheme {other:?}, use smtp or smtps")),
        };
        let port = url.port().unwrap_or(if tls == SmtpTls::Implicit { 465 } else { 587 });
        // `+` and `&` mean something in a form, but not here
        let decode = |s: &str| {
            let value = s.replace('+', "%2B").replace('&', "%26");
            url::form_urlencoded::parse(format!("x={value}").as_bytes()).next().map(|(_, v)| v.into_owned())
        };
        let auth = match (url.username(), url.password()) {
            ("", None) => SmtpAuth::None,
            (user, password) => {
                SmtpAuth::Password { user: decode(user).unwrap_or_default(), password: password.and_then(decode).unwrap_or_default() }
            }
        };
        Ok(Self { host, port, tls, auth, allow_plaintext_login: false })
    }
}

/// A file sent along with a mail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailAttachment {
    /// File name.
    pub filename: String,
    /// A MIME type such as `application/pdf`.
    pub content_type: String,
    /// Content.
    pub data: Vec<u8>,
}

/// One mail as it goes on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutgoingMail {
    /// `Name <addr>` or a bare address.
    pub from: String,
    /// Recipients; everyone sees everyone. Send separately where they must not ([`crate::SmtpMailer`]).
    pub to: Vec<String>,
    /// Copies.
    pub cc: Vec<String>,
    /// Reply address.
    pub reply_to: Option<String>,
    /// Subject.
    pub subject: String,
    /// Plain text; always there for mail programs without HTML.
    pub text: String,
    /// HTML alternative.
    pub html: Option<String>,
    /// Without angle brackets; `None` lets lettre make one.
    pub message_id: Option<String>,
    /// Without angle brackets.
    pub in_reply_to: Option<String>,
    /// Without angle brackets, oldest first.
    pub references: Vec<String>,
    /// With any, the mail is `multipart/mixed`: the text (and HTML), then the files.
    pub attachments: Vec<MailAttachment>,
}

fn mailbox(a: &str) -> Result<Mailbox, MailError> {
    // without the address: errors are logged and shown
    a.parse().map_err(|e| MailError::Invalid(format!("bad address: {e}")))
}

impl OutgoingMail {
    /// The lettre message.
    pub fn to_message(&self) -> Result<Message, MailError> {
        if self.to.is_empty() {
            return Err(MailError::Invalid("mail has no recipient".into()));
        }
        let mut b = Message::builder().from(mailbox(&self.from)?).subject(self.subject.clone());
        for to in &self.to {
            b = b.to(mailbox(to)?);
        }
        for cc in &self.cc {
            b = b.cc(mailbox(cc)?);
        }
        if let Some(r) = &self.reply_to {
            b = b.reply_to(mailbox(r)?);
        }
        b = b.message_id(self.message_id.as_ref().map(|id| format!("<{id}>")));
        if let Some(irt) = &self.in_reply_to {
            b = b.in_reply_to(format!("<{irt}>"));
        }
        if !self.references.is_empty() {
            b = b.references(self.references.iter().map(|r| format!("<{r}>")).collect::<Vec<_>>().join(" "));
        }
        let built = |r: Result<Message, lettre::error::Error>| r.map_err(|e| MailError::Invalid(format!("build mail: {e}")));
        let body = match &self.html {
            None if self.attachments.is_empty() => return built(b.header(ContentType::TEXT_PLAIN).body(self.text.clone())),
            None => MultiPart::mixed().singlepart(SinglePart::plain(self.text.clone())),
            Some(html) => {
                let alt = MultiPart::alternative_plain_html(self.text.clone(), html.clone());
                if self.attachments.is_empty() {
                    return built(b.multipart(alt));
                }
                MultiPart::mixed().multipart(alt)
            }
        };
        let mut parts = body;
        for a in &self.attachments {
            let ct = ContentType::parse(&a.content_type)
                .map_err(|e| MailError::Invalid(format!("attachment {:?}: content type {:?}: {e}", a.filename, a.content_type)))?;
            parts = parts.singlepart(Attachment::new(a.filename.clone()).body(a.data.clone(), ct));
        }
        built(b.multipart(parts))
    }

    /// The RFC 5322 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, MailError> {
        Ok(self.to_message()?.formatted())
    }
}

/// A lettre transport for `config` (30 s timeout). A login over plaintext to a remote host is
/// [`MailError::Invalid`] unless [`SmtpConfig::allow_plaintext_login`] is set.
pub fn transport(config: &SmtpConfig) -> Result<AsyncSmtpTransport<Tokio1Executor>, MailError> {
    let host = config.host.as_str();
    if config.tls == SmtpTls::None && config.auth != SmtpAuth::None && !is_stack_local(host) && !config.allow_plaintext_login {
        return Err(MailError::Invalid(format!("smtp: the login for {host} would be sent unencrypted; use starttls or tls")));
    }
    let builder = match config.tls {
        SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|e| MailError::Connect(format!("smtp starttls setup for {host}: {e}")))?,
        SmtpTls::Implicit => {
            AsyncSmtpTransport::<Tokio1Executor>::relay(host).map_err(|e| MailError::Connect(format!("smtp tls setup for {host}: {e}")))?
        }
    };
    let mut builder = builder.port(config.port).timeout(Some(std::time::Duration::from_secs(30)));
    match &config.auth {
        SmtpAuth::None => {}
        SmtpAuth::Password { user, password } => builder = builder.credentials(Credentials::new(user.clone(), password.clone())),
        SmtpAuth::XOAuth2 { user, access_token } => {
            builder = builder.credentials(Credentials::new(user.clone(), access_token.clone())).authentication(vec![Mechanism::Xoauth2]);
        }
    }
    Ok(builder.build())
}

/// Send one mail.
pub async fn send(config: &SmtpConfig, mail: &OutgoingMail) -> Result<(), MailError> {
    let msg = mail.to_message()?;
    let transport = transport(config)?;
    // The transport's timeout is per command, and a mail takes a dozen of them: a slow server must not keep one
    // mail longer than an outbox holds its claim, or a second process sends it again
    match tokio::time::timeout(SEND_TIMEOUT, transport.send(msg)).await {
        Ok(sent) => sent.map(|_| ()).map_err(smtp_error),
        Err(_) => Err(MailError::Connect(format!("smtp: no answer to the whole mail within {} s", SEND_TIMEOUT.as_secs()))),
    }
}

/// The longest [`send`] works on one mail. Shorter than the default claim of an outbox
/// ([`crate::outbox::RetryPolicy`]).
pub const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4 * 60);

/// Connect, EHLO and log in without sending.
pub async fn check(config: &SmtpConfig) -> Result<(), MailError> {
    match transport(config)?.test_connection().await {
        Ok(true) => Ok(()),
        Ok(false) => Err(MailError::Connect("smtp server did not accept the connection".into())),
        Err(e) => Err(smtp_error(e)),
    }
}

fn smtp_error(e: lettre::transport::smtp::Error) -> MailError {
    let text = e.to_string();
    // By the reply code, never by the text: that names recipients and queue ids ("user535@…", "DMARC
    // authentication failed") and would make a refused recipient look like a broken login. 530 = login required,
    // 534 = mechanism too weak, 535 = wrong login, 538 = encryption required for the login. A 4xx is never one:
    // "temporary authentication failure" is worth another try.
    let login_refused = e.status().is_some_and(|code| matches!(code.to_string().as_str(), "530" | "534" | "535" | "538"));
    if login_refused {
        MailError::Auth(format!("smtp: {text}"))
    } else if e.is_permanent() {
        MailError::Rejected(format!("smtp: {text}"))
    } else {
        MailError::Connect(format!("smtp: {text}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_defaults_by_host() {
        for local in ["localhost", "127.0.0.1", "::1", "mailpit"] {
            assert_eq!(SmtpTls::parse(None, local), Ok(SmtpTls::None), "{local}");
        }
        assert_eq!(SmtpTls::parse(None, "smtp.example.com"), Ok(SmtpTls::StartTls));
        assert_eq!(SmtpTls::parse(Some("tls"), "mailpit"), Ok(SmtpTls::Implicit));
        assert!(SmtpTls::parse(Some("ssl"), "x").is_err());
        assert!(!is_stack_local("") && !is_stack_local("smtp.example.com"));
    }

    #[test]
    fn smtp_url_like_nodemailer() {
        let c = SmtpConfig::from_url("smtps://user%40example.org:p%3Ass+w@mail.example.org").unwrap();
        assert_eq!((c.host.as_str(), c.port, c.tls), ("mail.example.org", 465, SmtpTls::Implicit));
        assert_eq!(c.auth, SmtpAuth::Password { user: "user@example.org".into(), password: "p:ss+w".into() });
        let c = SmtpConfig::from_url("smtps://u:a&b%26c=d@mail.example.org").unwrap();
        assert_eq!(c.auth, SmtpAuth::Password { user: "u".into(), password: "a&b&c=d".into() });
        let c = SmtpConfig::from_url("smtp://mail.example.org").unwrap();
        assert_eq!((c.port, c.tls, c.auth), (587, SmtpTls::StartTls, SmtpAuth::None));
        let c = SmtpConfig::from_url("smtp://mailpit:1025").unwrap();
        assert_eq!((c.port, c.tls), (1025, SmtpTls::None));
        for bad in ["mail.example.org", "http://x", "smtp://"] {
            assert!(SmtpConfig::from_url(bad).is_err(), "{bad}");
        }
        assert!(!format!("{:?}", SmtpConfig::from_url("smtps://u:hidden-pw@h.example").unwrap()).contains("hidden-pw"));
    }

    /// A server that refuses every sender with `reply`.
    async fn refusing(reply: &'static str) -> SmtpConfig {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 test\r\n").await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                let answer = if line.starts_with("EHLO") { "250 test" } else { reply };
                if w.write_all(format!("{answer}\r\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        SmtpConfig { host: "127.0.0.1".into(), port, tls: SmtpTls::None, auth: SmtpAuth::None, allow_plaintext_login: false }
    }

    #[tokio::test]
    async fn refusals_are_told_apart() {
        let err = |e: Result<(), MailError>| e.unwrap_err();
        assert!(err(send(&refusing("451 4.3.0 try later, id 4F535A").await, &base()).await).is_temporary());
        assert!(matches!(err(send(&refusing("550 5.7.1 no").await, &base()).await), MailError::Rejected(_)));
        assert!(matches!(err(send(&refusing("535 5.7.8 bad login").await, &base()).await), MailError::Auth(_)));
        // a refused recipient or mail is not a refused login, whatever the text says
        for reply in [
            "550 5.1.1 <user535@example.org>: Recipient address rejected",
            "550 5.7.26 DMARC authentication failed",
            "554 5.7.1 rejected, id 1535AB",
        ] {
            assert!(matches!(err(send(&refusing(reply).await, &base()).await), MailError::Rejected(_)), "{reply}");
        }
        assert!(err(send(&refusing("454 4.7.0 Temporary authentication failure").await, &base()).await).is_temporary());
        let mut bad = base();
        bad.to = vec!["someone@@example.org".into()];
        assert!(!err(send(&refusing("250 ok").await, &bad).await).to_string().contains("someone"), "no address in the error");
    }

    #[test]
    fn transports_build() {
        for tls in [SmtpTls::None, SmtpTls::StartTls, SmtpTls::Implicit] {
            let cfg = SmtpConfig {
                host: "smtp.example.com".into(),
                port: tls.default_port(),
                tls,
                auth: SmtpAuth::None,
                allow_plaintext_login: false,
            };
            transport(&cfg).expect("transport builds");
        }
    }

    #[test]
    fn no_login_over_plaintext_to_a_remote_host() {
        let cfg = |host: &str, tls| SmtpConfig {
            host: host.into(),
            port: 25,
            tls,
            auth: SmtpAuth::Password { user: "u".into(), password: "hidden-pw".into() },
            allow_plaintext_login: false,
        };
        for remote in ["smtp.example.com", "10.0.0.5", "134744072", "0x8080808"] {
            let err = transport(&cfg(remote, SmtpTls::None)).unwrap_err();
            assert!(matches!(&err, MailError::Invalid(m) if !m.contains("hidden-pw")), "{remote}: {err:?}");
            assert!(transport(&SmtpConfig { allow_plaintext_login: true, ..cfg(remote, SmtpTls::None) }).is_ok());
            assert!(transport(&SmtpConfig { auth: SmtpAuth::None, ..cfg(remote, SmtpTls::None) }).is_ok(), "nothing secret");
            assert!(transport(&cfg(remote, SmtpTls::StartTls)).is_ok());
        }
        for local in ["localhost", "127.0.0.1", "::1", "mailpit"] {
            assert!(transport(&cfg(local, SmtpTls::None)).is_ok(), "{local}");
        }
    }

    fn base() -> OutgoingMail {
        OutgoingMail {
            from: "\"Team North\" <app@example.org>".into(),
            to: vec!["ann@example.org".into()],
            subject: "Your table at Café Luna".into(),
            text: "Hello".into(),
            ..Default::default()
        }
    }

    #[test]
    fn plain_html_and_attachments() {
        let raw = String::from_utf8(base().to_bytes().unwrap()).unwrap();
        assert!(raw.contains("Content-Type: text/plain") && !raw.contains("multipart"), "{raw}");
        assert!(raw.contains("=?utf-8?b?Q2Fmw6k=?="), "non-ASCII subject is encoded: {raw}");
        let html = OutgoingMail { html: Some("<p>Hello</p>".into()), reply_to: Some("office@example.org".into()), ..base() };
        let raw = String::from_utf8(html.to_bytes().unwrap()).unwrap();
        assert!(raw.contains("multipart/alternative") && raw.contains("text/html"), "{raw}");
        assert!(raw.contains("Reply-To: office@example.org"), "{raw}");
        let att = OutgoingMail {
            attachments: vec![MailAttachment { filename: "a.pdf".into(), content_type: "application/pdf".into(), data: b"%PDF".to_vec() }],
            ..html
        };
        let raw = String::from_utf8(att.to_bytes().unwrap()).unwrap();
        assert!(raw.contains("multipart/mixed") && raw.contains("multipart/alternative") && raw.contains("filename=\"a.pdf\""), "{raw}");
        assert!(matches!(OutgoingMail { to: vec![], ..base() }.to_message(), Err(MailError::Invalid(_))));
        assert!(matches!(OutgoingMail { to: vec!["not an address".into()], ..base() }.to_message(), Err(MailError::Invalid(_))));
    }

    #[test]
    fn threading_headers() {
        let mail = OutgoingMail {
            message_id: Some("m.1@example.org".into()),
            in_reply_to: Some("abc@x".into()),
            references: vec!["first@x".into(), "abc@x".into()],
            ..base()
        };
        let raw = String::from_utf8(mail.to_bytes().unwrap()).unwrap();
        assert!(raw.contains("Message-ID: <m.1@example.org>") && raw.contains("In-Reply-To: <abc@x>"), "{raw}");
        assert!(raw.contains("References: <first@x> <abc@x>"), "{raw}");
    }
}
