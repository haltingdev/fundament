//! What an application sends, and the mailers that send it.

use std::sync::{Arc, Mutex};

use crate::smtp::{OutgoingMail, SmtpConfig};
use crate::{BoxFut, MailError};

/// A mail as an application writes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mail {
    /// Recipients, who never see each other.
    pub to: Vec<String>,
    /// Subject.
    pub subject: String,
    /// Plain text.
    pub text: String,
    /// HTML version.
    pub html: Option<String>,
    /// The sender's display name (e.g. the customer's name); the address comes from the configuration.
    pub from_name: Option<String>,
    /// Reply address.
    pub reply_to: Option<String>,
}

/// Something that sends mail.
pub trait Mailer: Send + Sync {
    /// Send to every recipient. An error means: try again later (an outbox does). With several recipients some may
    /// already have the mail then, so give an outbox one entry per recipient.
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFut<'a, ()>;
}

/// `"Name" <address>` from a configured sender (`App <app@example.org>` or `app@example.org`) and a display
/// name; quotes and backslashes in the name are dropped, since they could end or break the quoted name.
pub fn sender(configured: &str, name: Option<&str>) -> String {
    let address =
        configured.find('<').and_then(|i| configured[i + 1..].find('>').map(|j| &configured[i + 1..i + 1 + j])).unwrap_or(configured);
    match name {
        Some(n) if !n.is_empty() => format!("\"{}\" <{address}>", n.replace(['"', '\\'], "")),
        _ => configured.to_string(),
    }
}

/// SMTP, one message per recipient.
#[derive(Debug, Clone)]
pub struct SmtpMailer {
    config: SmtpConfig,
    from: String,
}

impl SmtpMailer {
    /// `from` as in `MAIL_FROM`.
    pub fn new(config: SmtpConfig, from: impl Into<String>) -> Self {
        Self { config, from: from.into() }
    }
}

impl Mailer for SmtpMailer {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let from = sender(&self.from, mail.from_name.as_deref());
            // like nodemailer: the sender's domain, not the container's host name
            let domain = from.rsplit_once('@').map(|(_, d)| d.trim_end_matches('>').to_string()).unwrap_or_else(|| "localhost".into());
            for to in &mail.to {
                let out = OutgoingMail {
                    from: from.clone(),
                    to: vec![to.clone()],
                    reply_to: mail.reply_to.clone(),
                    subject: mail.subject.clone(),
                    text: mail.text.clone(),
                    html: mail.html.clone(),
                    message_id: Some(format!("{}@{domain}", uuid::Uuid::new_v4())),
                    ..Default::default()
                };
                crate::smtp::send(&self.config, &out).await?;
            }
            Ok(())
        })
    }
}

/// Collects mails in memory (tests). Clones share the list.
#[derive(Debug, Clone, Default)]
pub struct MemoryMailer {
    sent: Arc<Mutex<Vec<Mail>>>,
    fail_next: Arc<Mutex<Vec<MailError>>>,
}

impl MemoryMailer {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Mail> {
        self.sent.lock().expect("mailer lock").clone()
    }

    /// Make the next sends fail with these errors, in order.
    pub fn fail_next(&self, errors: impl IntoIterator<Item = MailError>) {
        self.fail_next.lock().expect("mailer lock").extend(errors);
    }
}

impl Mailer for MemoryMailer {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let mut fail = self.fail_next.lock().expect("mailer lock");
            if !fail.is_empty() {
                return Err(fail.remove(0));
            }
            self.sent.lock().expect("mailer lock").push(mail.clone());
            Ok(())
        })
    }
}

/// One mail in the [`DevMailbox`].
#[derive(Debug, Clone)]
pub struct DevMail {
    /// Counter from 1.
    pub id: u64,
    /// The mail.
    pub mail: Mail,
}

/// Development without SMTP: prints each mail to stderr and keeps the last 50, so sign-in links can be
/// opened locally. Never in production: mails carry sign-in links and personal data.
#[derive(Debug, Clone, Default)]
pub struct DevMailbox {
    inner: Arc<Mutex<(u64, Vec<DevMail>)>>,
}

impl DevMailbox {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Newest first.
    pub fn mails(&self) -> Vec<DevMail> {
        self.inner.lock().expect("mailbox lock").1.clone()
    }
}

impl Mailer for DevMailbox {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let text = mail.text.lines().map(|l| format!("   {l}")).collect::<Vec<_>>().join("\n");
            eprintln!(
                "\n✉️  From: {}\n   To: {}\n   Subject: {}\n{text}\n",
                mail.from_name.as_deref().unwrap_or("–"),
                mail.to.join(", "),
                mail.subject
            );
            let mut g = self.inner.lock().expect("mailbox lock");
            g.0 += 1;
            let id = g.0;
            g.1.insert(0, DevMail { id, mail: mail.clone() });
            g.1.truncate(50);
            Ok(())
        })
    }
}

/// Production without SMTP: nothing is printed (contents must not reach logs) and every send fails, so an
/// outbox keeps trying for a while in case SMTP gets set up.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unconfigured;

impl Mailer for Unconfigured {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFut<'a, ()> {
        let n = mail.to.len();
        Box::pin(async move { Err(MailError::Connect(format!("no SMTP configured (SMTP_URL): mail to {n} recipient(s) not sent"))) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_with_and_without_a_name() {
        assert_eq!(sender("App <app@example.org>", Some("Team \"North\"")), "\"Team North\" <app@example.org>");
        assert_eq!(sender("app@example.org", Some("North\\")), "\"North\" <app@example.org>");
        assert_eq!(sender("app@example.org", Some("Team")), "\"Team\" <app@example.org>");
        assert_eq!(sender("App <app@example.org>", None), "App <app@example.org>");
    }

    #[tokio::test]
    async fn memory_dev_and_unconfigured() {
        let m = MemoryMailer::new();
        let mail = Mail { to: vec!["a@example.org".into()], subject: "s".into(), text: "t".into(), ..Default::default() };
        m.fail_next([MailError::Connect("down".into())]);
        assert!(m.send(&mail).await.is_err());
        m.send(&mail).await.unwrap();
        assert_eq!(m.clone().sent(), vec![mail.clone()]);
        let dev = DevMailbox::new();
        for _ in 0..55 {
            dev.send(&mail).await.unwrap();
        }
        let mails = dev.mails();
        assert_eq!((mails.len(), mails[0].id), (50, 55));
        let err = Unconfigured.send(&mail).await.unwrap_err();
        assert!(err.is_temporary() && !err.to_string().contains("a@example.org"), "no address in the error");
    }
}

#[cfg(test)]
mod live {
    /// Against a real SMTP server: `FUNDAMENT_TEST_SMTP=smtp://127.0.0.1:1025` (Mailpit).
    #[tokio::test]
    async fn sends_one_message_per_recipient() {
        let Ok(url) = std::env::var("FUNDAMENT_TEST_SMTP") else { return };
        let cfg = crate::smtp::SmtpConfig::from_url(&url).unwrap();
        crate::smtp::check(&cfg).await.unwrap();
        let m = super::SmtpMailer::new(cfg, "App <app@example.org>");
        let mail = super::Mail {
            to: vec!["a@example.org".into(), "b@example.org".into()],
            subject: "Test of fundament-mail äöü".into(),
            text: "Hello".into(),
            html: Some("<p>Hello</p>".into()),
            from_name: Some("Team North".into()),
            reply_to: Some("office@example.org".into()),
        };
        super::Mailer::send(&m, &mail).await.unwrap();
    }
}
