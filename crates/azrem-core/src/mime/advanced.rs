use super::*;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum HeaderProtection {
    #[default]
    None,
    Rfc9788,
    LegacyV1,
}
#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionLayout {
    #[default]
    Nested,
    Combined,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComposeOptions {
    pub html: Option<String>,
    pub protected_headers: HeaderProtection,
    pub encryption_layout: EncryptionLayout,
    pub require_encryption: bool,
}
#[derive(Clone, Serialize)]
pub struct ProtectedHeaders {
    pub scheme: HeaderProtection,
    pub headers: Headers,
    pub fields: Vec<String>,
    pub authenticated: bool,
    pub encrypted: bool,
    pub sender_mismatch: bool,
    pub outer_differences: Vec<String>,
    pub outer_tampering: Vec<String>,
}

fn header_values(part: &Part<'_>) -> Headers {
    let get = |name| part.headers.get_first_value(name).unwrap_or_default();
    Headers {
        from: get("From"),
        to: get("To"),
        subject: get("Subject"),
        cc: get("Cc"),
        reply_to: get("Reply-To"),
        date: get("Date"),
        message_id: get("Message-ID"),
        in_reply_to: get("In-Reply-To"),
        references: get("References"),
    }
}
fn blank_view(headers: Headers, kind: Kind) -> View {
    View {
        kind,
        headers,
        text: None,
        html_source: None,
        attachments: Vec::new(),
        released: false,
        verified: false,
        verification: None,
        protected_headers: None,
        encrypted: false,
        warnings: Vec::new(),
    }
}
fn id_list(value: &str) -> Result<()> {
    header_value(value)?;
    if value.split_whitespace().count() > 20
        || value.split_whitespace().any(|id| {
            !id.is_ascii()
                || id.len() > 200
                || !id.starts_with('<')
                || !id.ends_with('>')
                || !id[1..id.len() - 1].contains('@')
                || id[1..id.len() - 1].contains(['<', '>'])
        })
    {
        return Err(invalid("invalid message/thread identifier"));
    }
    Ok(())
}
fn fields(headers: &Headers) -> Result<Vec<(&'static str, String)>> {
    header_value(&headers.subject)?;
    let mut fields = vec![
        ("From", addresses(&headers.from, true)?),
        ("To", addresses(&headers.to, false)?),
        ("Subject", encoded_words(&headers.subject)),
    ];
    for (name, value, single) in [
        ("Cc", &headers.cc, false),
        ("Reply-To", &headers.reply_to, true),
    ] {
        if !value.is_empty() {
            fields.push((name, addresses(value, single)?));
        }
    }
    for (name, value) in [
        ("Message-ID", &headers.message_id),
        ("In-Reply-To", &headers.in_reply_to),
        ("References", &headers.references),
    ] {
        if !value.is_empty() {
            id_list(value)?;
            if name == "Message-ID" && value.split_whitespace().count() != 1 {
                return Err(invalid("one Message-ID required"));
            }
            fields.push((name, value.clone()));
        }
    }
    header_value(&headers.date)?;
    if !headers.date.is_empty() {
        parsed(mailparse::dateparse(&headers.date))?;
        fields.push(("Date", headers.date.clone()));
    }
    Ok(fields)
}
fn cid(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 200
        || !value.is_ascii()
        || value.bytes().any(|byte| {
            byte.is_ascii_control() || byte.is_ascii_whitespace() || b"<>\\\"".contains(&byte)
        })
    {
        return Err(invalid("invalid Content-ID"));
    }
    Ok(())
}
fn text_part(kind: &str, value: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(format!("Content-Type: text/{kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",base64_lines(&canonical_crlf(value.as_bytes()))).into_bytes())
}
fn attachment_part(attachment: &Attachment) -> Result<Zeroizing<Vec<u8>>> {
    let filename = percent_filename(&attachment.name)?;
    let media = if attachment.media_type.split('/').count() == 2
        && attachment
            .media_type
            .split('/')
            .all(|part| !part.is_empty())
        && attachment
            .media_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-+._".contains(&byte))
    {
        &attachment.media_type
    } else {
        "application/octet-stream"
    };
    let (disposition, content_id) = if let Some(value) = &attachment.content_id {
        cid(value)?;
        ("inline", format!("Content-ID: <{value}>\r\n"))
    } else {
        ("attachment", String::new())
    };
    Ok(Zeroizing::new(format!("Content-Type: {media}\r\nContent-Disposition: {disposition};\r\n filename*=utf-8''{filename}\r\n{content_id}Content-Transfer-Encoding: base64\r\n\r\n{}",base64_lines(&attachment.data)).into_bytes()))
}
fn wrapped(subtype: &str, parameters: &str, parts: &[Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    multipart(
        subtype,
        parameters,
        &parts.iter().map(|part| part.as_slice()).collect::<Vec<_>>(),
    )
}

pub(super) fn compose(
    gpg: &Gpg,
    request: ComposeRequest<'_>,
    options: &ComposeOptions,
) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted = matches!(
        request.protection,
        Protection::Encrypt | Protection::EncryptSign
    );
    let signed = matches!(
        request.protection,
        Protection::Sign | Protection::EncryptSign
    );
    if options.require_encryption && !encrypted {
        return Err(invalid(
            "reply/forward contains encrypted source material; keep encryption",
        ));
    }
    if options.protected_headers != HeaderProtection::None
        && !signed
        && !(encrypted && options.protected_headers == HeaderProtection::LegacyV1)
    {
        return Err(invalid("RFC 9788 header protection requires a signature"));
    }
    let mut headers = request.headers.clone();
    if headers.date.is_empty() {
        headers.date = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc2822)
            .map_err(|_| invalid("date formatting"))?;
    }
    if headers.message_id.is_empty() {
        headers.message_id = format!("<{}@azrem.invalid>", random_token());
    }
    let inner_fields = fields(&headers)?;
    let mut total = request
        .text
        .len()
        .checked_add(options.html.as_ref().map_or(0, String::len))
        .ok_or(Error::TooLarge)?;
    for attachment in request.attachments {
        total = total
            .checked_add(attachment.data.len())
            .ok_or(Error::TooLarge)?;
    }
    if total > MAX_PLAINTEXT || request.attachments.len() > 32 {
        return Err(Error::TooLarge);
    }
    let mut entity = text_part("plain", request.text);
    if let Some(html) = &options.html {
        entity = wrapped("alternative", "", &[entity, text_part("html", html)]);
    }
    let mut inline = Vec::new();
    let mut attachments = Vec::new();
    let mut content_ids = BTreeSet::new();
    for attachment in request.attachments {
        if let Some(id) = &attachment.content_id {
            if !content_ids.insert(id) {
                return Err(invalid("duplicate Content-ID"));
            }
            inline.push(attachment_part(attachment)?);
        } else {
            attachments.push(attachment_part(attachment)?);
        }
    }
    if !inline.is_empty() {
        inline.insert(0, entity);
        entity = wrapped("related", "", &inline);
    }
    if !attachments.is_empty() {
        attachments.insert(0, entity);
        entity = wrapped("mixed", "", &attachments);
    }
    let mut outer_fields = inner_fields.clone();
    if options.protected_headers != HeaderProtection::None {
        if encrypted {
            for (name, value) in &mut outer_fields {
                if *name == "Subject" {
                    *value = "[...]".into();
                }
            }
        }
        let marker = match options.protected_headers {
            HeaderProtection::Rfc9788 => {
                if encrypted {
                    "hp=\"cipher\""
                } else {
                    "hp=\"clear\""
                }
            }
            HeaderProtection::LegacyV1 => "protected-headers=\"v1\"",
            HeaderProtection::None => unreachable!(),
        };
        let mut protected = wrapped("mixed", &format!(";\r\n {marker}"), &[entity]);
        let mut prefix = String::new();
        for (name, value) in &inner_fields {
            prefix.push_str(&format!("{name}: {value}\r\n"));
        }
        if encrypted && options.protected_headers == HeaderProtection::Rfc9788 {
            for (name, value) in &outer_fields {
                prefix.push_str(&format!("HP-Outer: {name}: {value}\r\n"));
            }
        }
        let mut combined = Zeroizing::new(prefix.into_bytes());
        combined.append(&mut protected);
        entity = combined;
    }
    if entity.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let combined = signed && encrypted && options.encryption_layout == EncryptionLayout::Combined;
    if signed && !combined {
        let signature = gpg.mime_signature(request.signer, &entity, request.password)?;
        let part = format!("Content-Type: application/pgp-signature; name=signature.asc\r\nContent-Transfer-Encoding: 7bit\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\n{}",String::from_utf8_lossy(&canonical_crlf(&signature)));
        entity = multipart(
            "signed",
            ";\r\n protocol=\"application/pgp-signature\"; micalg=pgp-sha256",
            &[&entity, part.as_bytes()],
        );
    }
    if encrypted {
        let cipher = gpg.encrypt_with_options(
            request.recipients,
            &entity,
            combined.then_some(request.signer),
            Options {
                armor: true,
                signature_mode: SignatureMode::Detached,
            },
            if combined { request.password } else { None },
        )?;
        let data = format!("Content-Type: application/octet-stream; name=encrypted.asc\r\nContent-Transfer-Encoding: 7bit\r\nContent-Disposition: inline; filename=encrypted.asc\r\n\r\n{}",String::from_utf8_lossy(&canonical_crlf(&cipher)));
        entity = multipart(
            "encrypted",
            ";\r\n protocol=\"application/pgp-encrypted\"",
            &[
                b"Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
                data.as_bytes(),
            ],
        );
    }
    let mut message = Zeroizing::new(Vec::new());
    for (name, value) in outer_fields {
        message.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    message.extend_from_slice(b"MIME-Version: 1.0\r\n");
    message.extend_from_slice(&entity);
    if message.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    Ok(message)
}

fn kind(part: &Part<'_>) -> Kind {
    if part.kind() == Kind::Signed
        && part
            .children
            .first()
            .is_some_and(|child| kind(child) == Kind::Encrypted)
    {
        Kind::Encrypted
    } else {
        part.kind()
    }
}
struct Envelope {
    reports: Vec<VerificationReport>,
    encrypted: bool,
    parts: usize,
}
fn peel(
    part: &Part<'_>,
    gpg: &Gpg,
    action: ReadAction,
    expected: &str,
    password: Option<&str>,
    depth: usize,
    envelope: &mut Envelope,
) -> Result<Zeroizing<Vec<u8>>> {
    if depth > 8 {
        return Err(invalid("cryptographic envelope nesting limit"));
    }
    match part.kind() {
        Kind::Plain => Ok(Zeroizing::new(part.raw.to_vec())),
        Kind::Signed => {
            part.protocol("application/pgp-signature")?;
            if matches!(action, ReadAction::Verify | ReadAction::DecryptVerify) {
                let report = part.verify(gpg, expected)?;
                let accepted = report.all_valid;
                envelope.reports.push(report);
                if !accepted {
                    return Ok(Zeroizing::new(Vec::new()));
                }
            }
            peel(
                &part.children[0],
                gpg,
                action,
                expected,
                password,
                depth + 1,
                envelope,
            )
        }
        Kind::Encrypted => {
            if !matches!(action, ReadAction::Decrypt | ReadAction::DecryptVerify) {
                return Err(invalid("select decrypt/verify for the encrypted envelope"));
            }
            let decrypted = gpg.decrypt_mime_payload(&part.cipher()?, expected, password)?;
            envelope.encrypted = true;
            let rejected = matches!(action, ReadAction::DecryptVerify)
                && !decrypted.report.signatures.is_empty()
                && !decrypted.report.all_valid;
            envelope.reports.push(decrypted.report);
            if rejected {
                return Ok(Zeroizing::new(Vec::new()));
            }
            let clear = Part::parse(&decrypted.data, 0, &mut envelope.parts)?;
            peel(&clear, gpg, action, expected, password, depth + 1, envelope)
        }
    }
}
fn report(envelope: &Envelope, expected: &str) -> VerificationReport {
    let reports: Vec<_> = envelope
        .reports
        .iter()
        .filter(|report| !report.signatures.is_empty())
        .collect();
    VerificationReport {
        signatures: reports
            .iter()
            .flat_map(|report| report.signatures.clone())
            .collect(),
        all_valid: !reports.is_empty() && reports.iter().all(|report| report.all_valid),
        expected_signer: (!expected.is_empty()).then(|| expected.into()),
        expected_signer_matches: (!expected.is_empty()).then(|| {
            !reports.is_empty()
                && reports
                    .iter()
                    .all(|report| report.expected_signer_matches == Some(true))
        }),
        decryption_ok: envelope.encrypted,
        content_released: false,
    }
}
fn same_sender(left: &str, right: &str) -> bool {
    fn address(value: &str) -> Option<String> {
        let values = mailparse::addrparse(value).ok()?;
        if values.len() != 1 {
            return None;
        }
        if let mailparse::MailAddr::Single(value) = &values[0] {
            let (local, domain) = value.addr.rsplit_once('@')?;
            Some(format!("{local}@{}", domain.to_ascii_lowercase()))
        } else {
            None
        }
    }
    matches!((address(left),address(right)),(Some(left),Some(right)) if left == right)
}
fn protected(
    part: &Part<'_>,
    outer: &Part<'_>,
    authenticated: bool,
    encrypted: bool,
) -> Result<Option<ProtectedHeaders>> {
    let (scheme, expects_encryption) = if let Some(value) = part.ctype.params.get("hp") {
        match value.as_str() {
            "clear" => (HeaderProtection::Rfc9788, false),
            "cipher" => (HeaderProtection::Rfc9788, true),
            _ => return Err(invalid("unknown hp parameter")),
        }
    } else if part
        .ctype
        .params
        .get("protected-headers")
        .is_some_and(|value| value == "v1")
    {
        (HeaderProtection::LegacyV1, encrypted)
    } else {
        return Ok(None);
    };
    if expects_encryption && !encrypted {
        return Err(invalid(
            "protected headers expected encryption, but envelope is not encrypted",
        ));
    }
    let headers = header_values(part);
    let outer_headers = header_values(outer);
    if scheme == HeaderProtection::Rfc9788 && headers.from.is_empty()
        || part.headers.get_first_value("Subject").is_none()
    {
        return Err(invalid("protected From/Subject headers required"));
    }
    let fields: Vec<String> = [
        "From",
        "To",
        "Cc",
        "Reply-To",
        "Subject",
        "Message-ID",
        "In-Reply-To",
        "References",
        "Date",
    ]
    .into_iter()
    .filter(|name| part.headers.get_first_value(name).is_some())
    .map(str::to_owned)
    .collect();
    let mut differences = Vec::new();
    for name in [
        "From",
        "To",
        "Cc",
        "Reply-To",
        "Subject",
        "Message-ID",
        "In-Reply-To",
        "References",
        "Date",
    ] {
        if part.headers.get_first_value(name) != outer.headers.get_first_value(name) {
            differences.push(name.into());
        }
    }
    let mut tampering = Vec::new();
    let mut seen = std::collections::BTreeMap::<String, Vec<String>>::new();
    if scheme == HeaderProtection::Rfc9788 && encrypted {
        let copies = part.headers.get_all_headers("HP-Outer");
        if copies.len() > 64 {
            return Err(invalid("too many HP-Outer fields"));
        }
        for header in copies {
            let value = header.get_value();
            let (name, value) = value
                .split_once(':')
                .ok_or_else(|| invalid("invalid HP-Outer"))?;
            let name = name.trim();
            if name.is_empty()
                || name.len() > 78
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
                || name.eq_ignore_ascii_case("mime-version")
                || name.to_ascii_lowercase().starts_with("content-")
            {
                return Err(invalid("invalid non-structural HP-Outer field"));
            }
            seen.entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        for (name, expected) in &mut seen {
            let mut actual = outer
                .headers
                .get_all_values(name)
                .into_iter()
                .map(|value| value.trim().to_owned())
                .collect::<Vec<_>>();
            actual.sort();
            expected.sort();
            if actual != *expected {
                tampering.push(name.clone());
            }
        }
        if !seen.contains_key("from") {
            return Err(invalid("missing HP-Outer From field"));
        }
        for name in [
            "From",
            "To",
            "Cc",
            "Reply-To",
            "Subject",
            "Message-ID",
            "In-Reply-To",
            "References",
            "Date",
        ] {
            if outer.headers.get_first_value(name).is_some()
                && !seen.contains_key(&name.to_ascii_lowercase())
            {
                tampering.push(name.into());
            }
        }
    }
    Ok(Some(ProtectedHeaders {
        scheme,
        sender_mismatch: !headers.from.is_empty()
            && !same_sender(&headers.from, &outer_headers.from),
        headers,
        fields,
        authenticated,
        encrypted,
        outer_differences: differences,
        outer_tampering: tampering,
    }))
}

fn account(size: &mut usize, bytes: usize) -> Result<()> {
    *size = size.checked_add(bytes).ok_or(Error::TooLarge)?;
    if *size > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    Ok(())
}
fn append(target: &mut Option<String>, value: String) {
    if let Some(target) = target {
        target.push('\n');
        target.push_str(&value);
    } else {
        *target = Some(value);
    }
}
fn flowed(text: &str, delsp: bool) -> String {
    let mut output = String::new();
    let mut pending_depth = None;
    for raw in text.lines() {
        let depth = raw
            .chars()
            .take_while(|character| *character == '>')
            .count();
        let line = raw[depth..].strip_prefix(' ').unwrap_or(&raw[depth..]);
        if pending_depth.is_some_and(|previous| previous != depth || line == "-- ") {
            output.push('\n');
            pending_depth = None;
        }
        if pending_depth.is_none() {
            output.push_str(&">".repeat(depth));
            if depth > 0 {
                output.push(' ');
            }
        }
        let soft = line.ends_with(' ') && line != "-- ";
        output.push_str(if soft && delsp {
            &line[..line.len() - 1]
        } else {
            line
        });
        if soft {
            pending_depth = Some(depth);
        } else {
            output.push('\n');
            pending_depth = None;
        }
    }
    output
}
fn collect(
    part: &Part<'_>,
    view: &mut View,
    budget: &mut usize,
    force_attachment: bool,
) -> Result<()> {
    let disposition = part
        .headers
        .get_first_value("Content-Disposition")
        .map(|value| mailparse::parse_content_disposition(&value));
    let filename = disposition
        .as_ref()
        .and_then(|value| value.params.get("filename"))
        .or_else(|| part.ctype.params.get("name"));
    let attached = force_attachment
        || filename.is_some()
        || disposition.as_ref().is_some_and(|value| {
            matches!(value.disposition, mailparse::DispositionType::Attachment)
        });
    if part.kind() != Kind::Plain {
        account(budget, part.raw.len())?;
        if view.attachments.len() >= 32 {
            return Err(invalid("too many attachments"));
        }
        view.attachments.push(AttachmentView {
            name: format!("protected-part-{}.eml", view.attachments.len() + 1),
            media_type: "message/rfc822".into(),
            size: part.raw.len(),
            data_base64: STANDARD.encode(part.raw),
            content_id: None,
        });
        view.warnings.push("mixed_protection".into());
        return Ok(());
    }
    if !part.children.is_empty() && !attached {
        if part.ctype.mimetype == "multipart/alternative" {
            let mut choices = Vec::new();
            for child in &part.children {
                let mut choice = blank_view(Headers::default(), Kind::Plain);
                collect(child, &mut choice, budget, false)?;
                choices.push(choice);
            }
            let text = choices.iter().rposition(|choice| choice.text.is_some());
            let html = choices
                .iter()
                .rposition(|choice| choice.html_source.is_some());
            if let Some(index) = text {
                append(&mut view.text, choices[index].text.take().unwrap());
            }
            if let Some(index) = html {
                append(
                    &mut view.html_source,
                    choices[index].html_source.take().unwrap(),
                );
            }
            for (index, choice) in choices.into_iter().enumerate() {
                if Some(index) == text || Some(index) == html {
                    view.attachments.extend(choice.attachments);
                    view.warnings.extend(choice.warnings);
                }
            }
        } else if part.ctype.mimetype == "multipart/related" {
            let root = if let Some(start) = part.ctype.params.get("start") {
                let matches: Vec<_> = part
                    .children
                    .iter()
                    .enumerate()
                    .filter(|(_, child)| {
                        child.headers.get_first_value("Content-ID").as_ref() == Some(start)
                    })
                    .map(|(index, _)| index)
                    .collect();
                if matches.len() != 1 {
                    return Err(invalid("ambiguous or missing multipart/related root"));
                }
                matches[0]
            } else {
                0
            };
            for (index, child) in part.children.iter().enumerate() {
                collect(child, view, budget, index != root)?;
            }
        } else {
            for child in &part.children {
                if view
                    .protected_headers
                    .as_ref()
                    .is_some_and(|headers| headers.scheme == HeaderProtection::LegacyV1)
                    && child.ctype.mimetype == "text/rfc822-headers"
                    && child
                        .ctype
                        .params
                        .get("protected-headers")
                        .is_some_and(|value| value == "v1")
                {
                    account(budget, child.decoded()?.len())?;
                    continue;
                }
                collect(child, view, budget, false)?;
            }
        }
        if view.attachments.len() > 32 {
            return Err(invalid("too many attachments"));
        }
        return Ok(());
    }
    let data = if !part.children.is_empty() {
        Zeroizing::new(part.raw.to_vec())
    } else {
        Zeroizing::new(part.decoded()?)
    };
    account(budget, data.len())?;
    if !attached && ["text/plain", "text/html"].contains(&part.ctype.mimetype.as_str()) {
        let mut text =
            parsed(mailparse::parse_mail(part.raw)).and_then(|part| parsed(part.get_body()))?;
        account(budget, text.len().saturating_sub(data.len()))?;
        if part.ctype.mimetype == "text/plain" {
            if part
                .ctype
                .params
                .get("format")
                .is_some_and(|value| value.eq_ignore_ascii_case("flowed"))
            {
                let before = text.len();
                text = flowed(
                    &text,
                    part.ctype
                        .params
                        .get("delsp")
                        .is_some_and(|value| value.eq_ignore_ascii_case("yes")),
                );
                account(budget, text.len().saturating_sub(before))?;
            }
            append(&mut view.text, text);
        } else {
            append(&mut view.html_source, text);
        }
    } else {
        if view.attachments.len() >= 32 {
            return Err(invalid("too many attachments"));
        }
        let content_id = part.headers.get_first_value("Content-ID").map(|value| {
            value
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_owned()
        });
        if let Some(id) = &content_id {
            cid(id)?;
        }
        view.attachments.push(AttachmentView {
            name: filename.cloned().unwrap_or_else(|| {
                format!(
                    "part-{}{}",
                    view.attachments.len() + 1,
                    if part.ctype.mimetype == "message/rfc822" {
                        ".eml"
                    } else {
                        ""
                    }
                )
            }),
            media_type: part.ctype.mimetype.clone(),
            size: data.len(),
            data_base64: STANDARD.encode(&data),
            content_id,
        });
    }
    Ok(())
}

pub(super) fn read(
    gpg: &Gpg,
    raw: &[u8],
    action: ReadAction,
    expected: &str,
    password: Option<&str>,
) -> Result<View> {
    if raw.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    let mut count = 0;
    let root = Part::parse(raw, 0, &mut count)?;
    let message_kind = kind(&root);
    let mut view = blank_view(header_values(&root), message_kind);
    if root.kind() == Kind::Plain {
        if !matches!(action, ReadAction::Inspect) {
            return Err(invalid("message is not PGP/MIME protected"));
        }
        collect(&root, &mut view, &mut 0, false)?;
        view.released = true;
        return Ok(view);
    }
    if root.kind() == Kind::Signed {
        root.protocol("application/pgp-signature")?;
    } else {
        root.cipher()?;
    }
    if matches!(action, ReadAction::Inspect) {
        return Ok(view);
    }
    if message_kind == Kind::Signed && !matches!(action, ReadAction::Verify) {
        return Err(invalid("select signature verification"));
    }
    let mut envelope = Envelope {
        reports: Vec::new(),
        encrypted: false,
        parts: count,
    };
    let content = peel(&root, gpg, action, expected, password, 0, &mut envelope)?;
    view.encrypted = envelope.encrypted;
    let verify = matches!(action, ReadAction::Verify | ReadAction::DecryptVerify);
    let mut report = report(&envelope, expected);
    if verify && !report.all_valid {
        view.verification = Some(report);
        return Ok(view);
    }
    let clear = Part::parse(&content, 0, &mut 0)?;
    view.protected_headers = protected(
        &clear,
        &root,
        verify && report.all_valid,
        envelope.encrypted,
    )?;
    collect(&clear, &mut view, &mut 0, false)?;
    let mut ids = BTreeSet::new();
    for attachment in &view.attachments {
        if let Some(id) = &attachment.content_id {
            if !ids.insert(id) {
                return Err(invalid("duplicate Content-ID"));
            }
        }
    }
    view.released = true;
    view.verified = verify && report.all_valid;
    if verify {
        report.content_released = true;
        view.verification = Some(report);
    }
    Ok(view)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RespondKind {
    Reply,
    ReplyAll,
    ForwardInline,
    ForwardAttachment,
}
#[derive(Serialize)]
pub struct ResponseDraft {
    pub headers: Headers,
    pub text: String,
    pub attachments: Vec<AttachmentView>,
    pub options: ComposeOptions,
}
pub(super) fn respond(
    gpg: &Gpg,
    raw: &[u8],
    kind: RespondKind,
    identity: &str,
    expected: &str,
    password: Option<&str>,
) -> Result<ResponseDraft> {
    let inspected = read(gpg, raw, ReadAction::Inspect, expected, None)?;
    let action = match inspected.kind {
        Kind::Plain => ReadAction::Inspect,
        Kind::Signed => ReadAction::Verify,
        Kind::Encrypted => ReadAction::DecryptVerify,
    };
    let view = read(gpg, raw, action, expected, password)?;
    if !view.released || view.kind != Kind::Plain && !view.verified {
        return Err(invalid(
            "verify all signatures before preparing a reply or forward",
        ));
    }
    addresses(identity, true)?;
    if matches!(kind, RespondKind::Reply | RespondKind::ReplyAll)
        && view
            .protected_headers
            .as_ref()
            .is_some_and(|headers| headers.sender_mismatch)
    {
        return Err(invalid(
            "outer/protected From mismatch; choose recipients explicitly in a new draft",
        ));
    }
    let mut effective = view.headers.clone();
    if let Some(protected) = view
        .protected_headers
        .as_ref()
        .filter(|headers| headers.authenticated)
    {
        let inner = &protected.headers;
        for field in &protected.fields {
            match field.as_str() {
                "From" => effective.from = inner.from.clone(),
                "To" => effective.to = inner.to.clone(),
                "Cc" => effective.cc = inner.cc.clone(),
                "Reply-To" => effective.reply_to = inner.reply_to.clone(),
                "Subject" => effective.subject = inner.subject.clone(),
                "Message-ID" => effective.message_id = inner.message_id.clone(),
                "In-Reply-To" => effective.in_reply_to = inner.in_reply_to.clone(),
                "References" => effective.references = inner.references.clone(),
                "Date" => effective.date = inner.date.clone(),
                _ => {}
            }
        }
        if protected.fields.iter().any(|field| field == "From")
            && !protected.fields.iter().any(|field| field == "Reply-To")
        {
            effective.reply_to.clear();
        }
    }
    let source = &effective;
    let reply = matches!(kind, RespondKind::Reply | RespondKind::ReplyAll);
    let mut headers = Headers {
        from: identity.into(),
        subject: format!(
            "{}{}",
            if reply {
                if source.subject.to_ascii_lowercase().starts_with("re:") {
                    ""
                } else {
                    "Re: "
                }
            } else {
                "Fwd: "
            },
            source.subject
        ),
        ..Headers::default()
    };
    if reply {
        let target = if source.reply_to.is_empty() {
            &source.from
        } else {
            &source.reply_to
        };
        headers.to = target.clone();
        addresses(&headers.to, false)?;
        if matches!(kind, RespondKind::ReplyAll) {
            let mut values = Vec::new();
            let mut seen = BTreeSet::new();
            for list in [&headers.to, &source.to, &source.cc] {
                for address in parsed(mailparse::addrparse(list))?.iter() {
                    if let mailparse::MailAddr::Single(address) = address {
                        if !same_sender(&address.addr, identity)
                            && seen.insert(
                                address
                                    .addr
                                    .rsplit_once('@')
                                    .map(|(local, domain)| {
                                        format!("{local}@{}", domain.to_ascii_lowercase())
                                    })
                                    .unwrap_or_else(|| address.addr.clone()),
                            )
                        {
                            values.push(address.addr.clone());
                        }
                    }
                }
            }
            if values.is_empty() {
                return Err(invalid(
                    "no reply-all recipients other than the selected identity",
                ));
            }
            headers.to = values.join(", ");
        }
        if !source.message_id.is_empty()
            && id_list(&source.message_id).is_ok()
            && source.message_id.split_whitespace().count() == 1
        {
            headers.in_reply_to = source.message_id.clone();
            let mut ids = source
                .references
                .split_whitespace()
                .filter(|id| id_list(id).is_ok())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if !ids.contains(&source.message_id) {
                ids.push(source.message_id.clone());
            }
            headers.references = ids
                .into_iter()
                .rev()
                .take(16)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    let mut attachments = Vec::new();
    let text = if matches!(kind, RespondKind::ForwardAttachment) {
        attachments.push(AttachmentView {
            name: "original.eml".into(),
            media_type: "message/rfc822".into(),
            size: raw.len(),
            data_base64: STANDARD.encode(raw),
            content_id: None,
        });
        "Original message attached; its cryptographic envelope is unchanged.\n".into()
    } else {
        if matches!(kind, RespondKind::ForwardInline) {
            attachments = view.attachments.clone();
        }
        let body = view
            .text
            .as_deref()
            .or(view.html_source.as_deref())
            .unwrap_or("");
        format!(
            "\n\n{}\n{}",
            if reply {
                "Quoted message:"
            } else {
                "Forwarded content (original signature is not transferred):"
            },
            body.lines()
                .map(|line| format!("> {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    if text.len() > MAX_PLAINTEXT || headers.subject.len() > 2048 {
        return Err(Error::TooLarge);
    }
    header_value(&headers.subject)?;
    if reply {
        addresses(&headers.to, false)?;
    }
    Ok(ResponseDraft {
        headers,
        text,
        attachments,
        options: ComposeOptions {
            protected_headers: HeaderProtection::Rfc9788,
            require_encryption: view.encrypted,
            ..ComposeOptions::default()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hp_outer_supports_removed_subject_and_repeated_extension_fields() {
        let inner=Part::parse(b"From: alice@example.invalid\r\nSubject: secret\r\nHP-Outer: From: alice@example.invalid\r\nHP-Outer: X-Example: first\r\nHP-Outer: X-Example: second\r\nContent-Type: text/plain; hp=cipher\r\n\r\nbody",0,&mut 0).unwrap();
        let outer=Part::parse(b"From: alice@example.invalid\r\nX-Example: first\r\nX-Example: second\r\nContent-Type: text/plain\r\n\r\nouter",0,&mut 0).unwrap();
        let headers = protected(&inner, &outer, true, true).unwrap().unwrap();
        assert!(headers.outer_tampering.is_empty() && headers.authenticated);
        let changed=Part::parse(b"From: alice@example.invalid\r\nX-Example: first\r\nX-Example: changed\r\nSubject: injected\r\n\r\nouter",0,&mut 0).unwrap();
        let headers = protected(&inner, &changed, true, true).unwrap().unwrap();
        assert!(headers
            .outer_tampering
            .iter()
            .any(|field| field == "x-example"));
        assert!(headers
            .outer_tampering
            .iter()
            .any(|field| field == "Subject"));
        assert!(protected(&inner, &outer, true, false).is_err());
    }
}
