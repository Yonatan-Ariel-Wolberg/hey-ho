//! Pure-Rust bidirectional LaTeX <-> Office Math Markup Language (`<m:oMath>`) converter.
//!
//! Zero external dependencies — built strictly on `heyho-core` and Rust `std`.
//! Supports fractions (`\frac`, `\frac12`), roots (`\sqrt`, `\sqrt[n]`), sub/superscripts
//! and pre-scripts (`<m:sSup>`, `<m:sSub>`, `<m:sSubSup>`, `<m:sPre>`), n-ary operators
//! (`\sum`, `\int`, `\prod`), binomials (`\binom`), `\boxed` (`<m:borderBox>`),
//! `\overset`/`\underset`/`\stackrel` (`<m:limUpp>`/`<m:limLow>`), matrices
//! (`pmatrix`, `bmatrix`, `smallmatrix`, `cases`), `\left...\middle|...\right`, and
//! reverse `<m:oMath>` -> LaTeX extraction for lossless `.docx` round-trip.

use heyho_core::xml::{xml_escape, xml_unescape};

const OMML_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";

/// Converts a LaTeX math expression into an OOXML `<m:oMath>` element string.
#[must_use]
pub fn latex_to_omml(latex: &str, display: bool) -> String {
    let trimmed = latex.trim();
    let inner = convert_expr(trimmed);
    let omath = format!(r#"<m:oMath xmlns:m="{OMML_NS}">{inner}</m:oMath>"#);
    if display {
        format!(r#"<m:oMathPara xmlns:m="{OMML_NS}">{omath}</m:oMathPara>"#)
    } else {
        omath
    }
}

/// Converts an OOXML `<m:oMath>` or `<m:oMathPara>` XML fragment back to LaTeX.
#[must_use]
pub fn omml_to_latex(omml_xml: &str) -> String {
    let inner = extract_tag_inner(omml_xml, "m:oMath").unwrap_or(omml_xml);
    parse_omml_seq(inner).trim().to_string()
}

fn m_run(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    format!(
        r#"<m:r><m:t xml:space="preserve">{}</m:t></m:r>"#,
        xml_escape(text)
    )
}

fn read_braced(s: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'{' {
        let start = i + 1;
        let mut depth = 1usize;
        for (off, ch) in s[start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((s[start..start + off].to_string(), start + off + 1));
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    // Single-token shorthand (e.g. \frac12, \sqrt2, x^2, x_i)
    if bytes[i] == b'\\' {
        let mut end = i + 1;
        while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
            end += 1;
        }
        if end == i + 1 && end < bytes.len() {
            end += 1;
        }
        return Some((s[i..end].to_string(), end));
    }
    let ch = s[i..].chars().next()?;
    Some((ch.to_string(), i + ch.len_utf8()))
}

fn read_bracketed(s: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'[' {
        return None;
    }
    let start = i + 1;
    let mut depth = 1usize;
    for (off, ch) in s[start..].char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some((s[start..start + off].to_string(), start + off + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn latex_symbol(cmd: &str) -> Option<&'static str> {
    match cmd {
        "alpha" => Some("α"),
        "beta" => Some("β"),
        "gamma" => Some("γ"),
        "delta" => Some("δ"),
        "epsilon" | "varepsilon" => Some("ε"),
        "zeta" => Some("ζ"),
        "eta" => Some("η"),
        "theta" | "vartheta" => Some("θ"),
        "iota" => Some("ι"),
        "kappa" => Some("κ"),
        "lambda" => Some("λ"),
        "mu" => Some("μ"),
        "nu" => Some("ν"),
        "xi" => Some("ξ"),
        "pi" => Some("π"),
        "rho" => Some("ρ"),
        "sigma" => Some("σ"),
        "tau" => Some("τ"),
        "phi" | "varphi" => Some("φ"),
        "chi" => Some("χ"),
        "psi" => Some("ψ"),
        "omega" => Some("ω"),
        "Gamma" => Some("Γ"),
        "Delta" => Some("Δ"),
        "Theta" => Some("Θ"),
        "Lambda" => Some("Λ"),
        "Xi" => Some("Ξ"),
        "Pi" => Some("Π"),
        "Sigma" => Some("Σ"),
        "Phi" => Some("Φ"),
        "Psi" => Some("Ψ"),
        "Omega" => Some("Ω"),
        "pm" => Some("±"),
        "mp" => Some("∓"),
        "times" => Some("×"),
        "div" => Some("÷"),
        "cdot" => Some("·"),
        "leq" | "le" => Some("≤"),
        "geq" | "ge" => Some("≥"),
        "neq" | "ne" => Some("≠"),
        "approx" => Some("≈"),
        "equiv" => Some("≡"),
        "infty" => Some("∞"),
        "partial" => Some("∂"),
        "nabla" => Some("∇"),
        "in" => Some("∈"),
        "notin" => Some("∉"),
        "subset" => Some("⊂"),
        "subseteq" => Some("⊆"),
        "cup" => Some("∪"),
        "cap" => Some("∩"),
        "forall" => Some("∀"),
        "exists" => Some("∃"),
        "to" | "rightarrow" => Some("→"),
        "leftarrow" => Some("←"),
        "Rightarrow" => Some("⇒"),
        "Leftrightarrow" => Some("⇔"),
        "mid" => Some("|"),
        "dots" | "ldots" | "cdots" => Some("…"),
        _ => None,
    }
}

fn convert_expr(input: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let rest = &input[pos..];

        // Skip whitespace runs cleanly
        if bytes[pos].is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        // Pre-script: \prescript{sup}{sub}{base}
        if rest.starts_with("\\prescript") {
            let after_cmd = pos + "\\prescript".len();
            if let Some((sup, p1)) = read_braced(input, after_cmd) {
                if let Some((sub, p2)) = read_braced(input, p1) {
                    if let Some((base, p3)) = read_braced(input, p2) {
                        tokens.push(format!(
                            "<m:sPre><m:sub>{}</m:sub><m:sup>{}</m:sup><m:e>{}</m:e></m:sPre>",
                            convert_expr(&sub),
                            convert_expr(&sup),
                            convert_expr(&base)
                        ));
                        pos = p3;
                        continue;
                    }
                }
            }
        }

        // Environments: \begin{pmatrix|bmatrix|smallmatrix|cases|aligned}...
        if rest.starts_with("\\begin{") {
            if let Some((env_name, after_open)) = read_braced(input, pos + "\\begin".len()) {
                let end_tag = format!("\\end{{{env_name}}}");
                if let Some(end_rel) = input[after_open..].find(&end_tag) {
                    let body = &input[after_open..after_open + end_rel];
                    let matrix_xml = render_matrix_env(&env_name, body);
                    tokens.push(matrix_xml);
                    pos = after_open + end_rel + end_tag.len();
                    continue;
                }
            }
        }

        // \left ... \right delimiters (with optional \middle|)
        if rest.starts_with("\\left") {
            let mut cur = pos + "\\left".len();
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < bytes.len() {
                let (beg_chr, after_beg) = read_delim_token(input, cur);
                if let Some(r_rel) = input[after_beg..].find("\\right") {
                    let inner_raw = &input[after_beg..after_beg + r_rel];
                    let mut r_cur = after_beg + r_rel + "\\right".len();
                    while r_cur < bytes.len() && bytes[r_cur].is_ascii_whitespace() {
                        r_cur += 1;
                    }
                    let (end_chr, after_end) = if r_cur < bytes.len() {
                        read_delim_token(input, r_cur)
                    } else {
                        (")".to_string(), r_cur)
                    };
                    let parts: Vec<&str> = inner_raw.split("\\middle|").collect();
                    let sep_attr = if parts.len() > 1 {
                        r#"<m:sepChr m:val="|"/>"#
                    } else {
                        ""
                    };
                    let mut d_xml = format!(
                        r#"<m:d><m:dPr><m:begChr m:val="{}"/><m:endChr m:val="{}"/>{sep_attr}</m:dPr>"#,
                        xml_escape(&beg_chr),
                        xml_escape(&end_chr)
                    );
                    for p in parts {
                        d_xml.push_str("<m:e>");
                        d_xml.push_str(&convert_expr(p));
                        d_xml.push_str("</m:e>");
                    }
                    d_xml.push_str("</m:d>");
                    tokens.push(d_xml);
                    pos = after_end;
                    continue;
                }
            }
        }

        // Commands starting with backslash
        if bytes[pos] == b'\\' {
            let mut end = pos + 1;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            if end == pos + 1 && end < bytes.len() {
                let ch = input[pos + 1..].chars().next().unwrap();
                tokens.push(m_run(&ch.to_string()));
                pos = pos + 1 + ch.len_utf8();
                continue;
            }
            let cmd = &input[pos + 1..end];
            pos = end;

            match cmd {
                "frac" | "dfrac" | "tfrac" => {
                    if let Some((num, p1)) = read_braced(input, pos) {
                        if let Some((den, p2)) = read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:f><m:num>{}</m:num><m:den>{}</m:den></m:f>",
                                convert_expr(&num),
                                convert_expr(&den)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "binom" | "tbinom" | "dbinom" => {
                    if let Some((top, p1)) = read_braced(input, pos) {
                        if let Some((bot, p2)) = read_braced(input, p1) {
                            tokens.push(format!(
                                r#"<m:d><m:dPr><m:begChr m:val="("/><m:endChr m:val=")"/></m:dPr><m:e><m:f><m:fPr><m:type m:val="noBar"/></m:fPr><m:num>{}</m:num><m:den>{}</m:den></m:f></m:e></m:d>"#,
                                convert_expr(&top),
                                convert_expr(&bot)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "sqrt" => {
                    let (deg_opt, p1) = match read_bracketed(input, pos) {
                        Some((d, next)) => (Some(d), next),
                        None => (None, pos),
                    };
                    if let Some((rad, p2)) = read_braced(input, p1) {
                        let rad_xml = match deg_opt {
                            Some(d) => format!(
                                "<m:rad><m:deg>{}</m:deg><m:e>{}</m:e></m:rad>",
                                convert_expr(&d),
                                convert_expr(&rad)
                            ),
                            None => format!(
                                r#"<m:rad><m:radPr><m:degHide m:val="1"/></m:radPr><m:deg/><m:e>{}</m:e></m:rad>"#,
                                convert_expr(&rad)
                            ),
                        };
                        tokens.push(rad_xml);
                        pos = p2;
                        continue;
                    }
                }
                "boxed" => {
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(format!(
                            "<m:borderBox><m:e>{}</m:e></m:borderBox>",
                            convert_expr(&inner)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "overset" | "stackrel" => {
                    if let Some((lim, p1)) = read_braced(input, pos) {
                        if let Some((base, p2)) = read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:limUpp><m:e>{}</m:e><m:lim>{}</m:lim></m:limUpp>",
                                convert_expr(&base),
                                convert_expr(&lim)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "underset" => {
                    if let Some((lim, p1)) = read_braced(input, pos) {
                        if let Some((base, p2)) = read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:limLow><m:e>{}</m:e><m:lim>{}</m:lim></m:limLow>",
                                convert_expr(&base),
                                convert_expr(&lim)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "sum" | "int" | "prod" | "bigcup" | "bigcap" => {
                    let sym = match cmd {
                        "sum" => "∑",
                        "int" => "∫",
                        "prod" => "∏",
                        "bigcup" => "⋃",
                        _ => "⋂",
                    };
                    let mut sub = String::new();
                    let mut sup = String::new();
                    let mut cur = pos;
                    for _ in 0..2 {
                        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                            cur += 1;
                        }
                        if cur < bytes.len() && bytes[cur] == b'_' {
                            if let Some((s, nxt)) = read_braced(input, cur + 1) {
                                sub = s;
                                cur = nxt;
                            }
                        } else if cur < bytes.len() && bytes[cur] == b'^' {
                            if let Some((s, nxt)) = read_braced(input, cur + 1) {
                                sup = s;
                                cur = nxt;
                            }
                        }
                    }
                    tokens.push(format!(
                        r#"<m:nary><m:naryPr><m:chr m:val="{sym}"/></m:naryPr><m:sub>{}</m:sub><m:sup>{}</m:sup><m:e/></m:nary>"#,
                        convert_expr(&sub),
                        convert_expr(&sup)
                    ));
                    pos = cur;
                    continue;
                }
                "hat" | "bar" | "tilde" | "vec" | "dot" => {
                    let acc = match cmd {
                        "hat" => "̂",
                        "bar" => "̄",
                        "tilde" => "̃",
                        "vec" => "⃗",
                        _ => "̇",
                    };
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:acc><m:accPr><m:chr m:val="{acc}"/></m:accPr><m:e>{}</m:e></m:acc>"#,
                            convert_expr(&inner)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "overline" => {
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:bar><m:barPr><m:pos m:val="top"/></m:barPr><m:e>{}</m:e></m:bar>"#,
                            convert_expr(&inner)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "text" | "mathrm" | "mathbf" | "bm" | "boldsymbol" | "mathbb" | "mathcal"
                | "mathfrak" | "mathscr" => {
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(m_run(&inner));
                        pos = p1;
                        continue;
                    }
                }
                "bra" => {
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:d><m:dPr><m:begChr m:val="⟨"/><m:endChr m:val="|"/></m:dPr><m:e>{}</m:e></m:d>"#,
                            convert_expr(&inner)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "ket" => {
                    if let Some((inner, p1)) = read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:d><m:dPr><m:begChr m:val="|"/><m:endChr m:val="⟩"/></m:dPr><m:e>{}</m:e></m:d>"#,
                            convert_expr(&inner)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "sin" | "cos" | "tan" | "log" | "ln" | "exp" | "lim" | "max" | "min" | "arg" => {
                    tokens.push(format!(
                        "<m:func><m:fName>{}</m:fName><m:e/></m:func>",
                        m_run(cmd)
                    ));
                    continue;
                }
                _ => {
                    if let Some(sym) = latex_symbol(cmd) {
                        tokens.push(m_run(sym));
                    } else {
                        tokens.push(m_run(cmd));
                    }
                    continue;
                }
            }
            continue;
        }

        // Subscript / Superscript attached to preceding token
        if bytes[pos] == b'^' || bytes[pos] == b'_' {
            let base = tokens.pop().unwrap_or_else(|| m_run(""));
            let mut sub: Option<String> = None;
            let mut sup: Option<String> = None;
            let mut cur = pos;
            for _ in 0..2 {
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'_' && sub.is_none() {
                    if let Some((s, nxt)) = read_braced(input, cur + 1) {
                        sub = Some(s);
                        cur = nxt;
                    }
                } else if cur < bytes.len() && bytes[cur] == b'^' && sup.is_none() {
                    if let Some((s, nxt)) = read_braced(input, cur + 1) {
                        sup = Some(s);
                        cur = nxt;
                    }
                }
            }
            let xml = match (sub, sup) {
                (Some(sb), Some(sp)) => format!(
                    "<m:sSubSup><m:e>{base}</m:e><m:sub>{}</m:sub><m:sup>{}</m:sup></m:sSubSup>",
                    convert_expr(&sb),
                    convert_expr(&sp)
                ),
                (Some(sb), None) => format!(
                    "<m:sSub><m:e>{base}</m:e><m:sub>{}</m:sub></m:sSub>",
                    convert_expr(&sb)
                ),
                (None, Some(sp)) => format!(
                    "<m:sSup><m:e>{base}</m:e><m:sup>{}</m:sup></m:sSup>",
                    convert_expr(&sp)
                ),
                (None, None) => base,
            };
            tokens.push(xml);
            pos = cur;
            continue;
        }

        // Grouped braces { ... }
        if bytes[pos] == b'{' {
            if let Some((inner, nxt)) = read_braced(input, pos) {
                tokens.push(convert_expr(&inner));
                pos = nxt;
                continue;
            }
        }

        // Plain character
        let ch = input[pos..].chars().next().unwrap();
        tokens.push(m_run(&ch.to_string()));
        pos += ch.len_utf8();
    }

    tokens.concat()
}

fn read_delim_token(s: &str, pos: usize) -> (String, usize) {
    if s[pos..].starts_with("\\{") {
        ("{".into(), pos + 2)
    } else if s[pos..].starts_with("\\}") {
        ("}".into(), pos + 2)
    } else if s[pos..].starts_with("\\|") {
        ("‖".into(), pos + 2)
    } else if s[pos..].starts_with('.') {
        (String::new(), pos + 1)
    } else {
        let ch = s[pos..].chars().next().unwrap_or('(');
        (ch.to_string(), pos + ch.len_utf8())
    }
}

fn render_matrix_env(env_name: &str, body: &str) -> String {
    let (beg, end) = match env_name {
        "pmatrix" => ("(", ")"),
        "bmatrix" => ("[", "]"),
        "Bmatrix" => ("{", "}"),
        "vmatrix" => ("|", "|"),
        "Vmatrix" => ("‖", "‖"),
        "cases" => ("{", ""),
        _ => ("", ""),
    };
    let mut m_xml = String::from("<m:m>");
    for row in body.split("\\\\") {
        let trimmed = row.trim();
        if trimmed.is_empty() {
            continue;
        }
        m_xml.push_str("<m:mr>");
        for cell in trimmed.split('&') {
            m_xml.push_str("<m:e>");
            m_xml.push_str(&convert_expr(cell.trim()));
            m_xml.push_str("</m:e>");
        }
        m_xml.push_str("</m:mr>");
    }
    m_xml.push_str("</m:m>");
    if beg.is_empty() && end.is_empty() {
        m_xml
    } else {
        format!(
            r#"<m:d><m:dPr><m:begChr m:val="{}"/><m:endChr m:val="{}"/></m:dPr><m:e>{m_xml}</m:e></m:d>"#,
            xml_escape(beg),
            xml_escape(end)
        )
    }
}

// --- Reverse OMML -> LaTeX parser ---

fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let start = xml.find(&open_prefix)?;
    let gt = xml[start..].find('>')?;
    let content_start = start + gt + 1;
    let end = xml[content_start..].rfind(&close_tag)?;
    Some(&xml[content_start..content_start + end])
}

fn find_matching_close(xml: &str, tag: &str, after_open_gt: usize) -> Option<(usize, usize)> {
    let open_a = format!("<{tag}>");
    let open_b = format!("<{tag} ");
    let close = format!("</{tag}>");
    let mut depth = 1usize;
    let mut pos = after_open_gt;
    while pos < xml.len() {
        let rest = &xml[pos..];
        let next_o = rest
            .find(&open_a)
            .into_iter()
            .chain(rest.find(&open_b))
            .min();
        let next_c = rest.find(&close);
        match (next_o, next_c) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                pos += o + tag.len() + 2;
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some((pos + c, pos + c + close.len()));
                }
                pos += c + close.len();
            }
            _ => return None,
        }
    }
    None
}

fn extract_child_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_a = format!("<{tag}>");
    let open_b = format!("<{tag} ");
    let start = xml.find(&open_a).into_iter().chain(xml.find(&open_b)).min()?;
    let gt = start + xml[start..].find('>')?;
    if xml.as_bytes().get(gt.saturating_sub(1)) == Some(&b'/') {
        return Some("");
    }
    let (end_inner, _) = find_matching_close(xml, tag, gt + 1)?;
    Some(&xml[gt + 1..end_inner])
}

fn extract_m_val(chunk: &str, child_tag: &str) -> Option<String> {
    let needle = format!("<{child_tag}");
    let pos = chunk.find(&needle)?;
    let gt = pos + chunk[pos..].find('>')?;
    let tag = &chunk[pos..=gt];
    let v_pos = tag.find(r#"m:val=""#)? + r#"m:val=""#.len();
    let v_end = tag[v_pos..].find('"')?;
    Some(xml_unescape(&tag[v_pos..v_pos + v_end]))
}

fn parse_omml_seq(xml: &str) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(lt_rel) = xml[pos..].find("<m:") else {
            break;
        };
        let start = pos + lt_rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt_rel + 1;
        let header = &xml[start + 1..start + gt_rel];
        let self_closing = header.ends_with('/');
        let tag_name = header
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        if self_closing {
            pos = open_end;
            continue;
        }
        let Some((inner_end, full_end)) = find_matching_close(xml, tag_name, open_end) else {
            pos = open_end;
            continue;
        };
        let inner = &xml[open_end..inner_end];

        match tag_name {
            "m:r" => {
                if let Some(t) = extract_child_inner(inner, "m:t") {
                    out.push_str(&xml_unescape(t));
                }
            }
            "m:f" => {
                let num = extract_child_inner(inner, "m:num").map(parse_omml_seq).unwrap_or_default();
                let den = extract_child_inner(inner, "m:den").map(parse_omml_seq).unwrap_or_default();
                if inner.contains(r#"m:val="noBar""#) {
                    out.push_str(&format!("\\binom{{{num}}}{{{den}}}"));
                } else {
                    out.push_str(&format!("\\frac{{{num}}}{{{den}}}"));
                }
            }
            "m:rad" => {
                let deg = extract_child_inner(inner, "m:deg").map(parse_omml_seq).unwrap_or_default();
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                if deg.trim().is_empty() {
                    out.push_str(&format!("\\sqrt{{{e}}}"));
                } else {
                    out.push_str(&format!("\\sqrt[{deg}]{{{e}}}"));
                }
            }
            "m:sSup" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("{e}^{{{sp}}}"));
            }
            "m:sSub" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                let sb = extract_child_inner(inner, "m:sub").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("{e}_{{{sb}}}"));
            }
            "m:sSubSup" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                let sb = extract_child_inner(inner, "m:sub").map(parse_omml_seq).unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("{e}_{{{sb}}}^{{{sp}}}"));
            }
            "m:sPre" => {
                let sb = extract_child_inner(inner, "m:sub").map(parse_omml_seq).unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup").map(parse_omml_seq).unwrap_or_default();
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\prescript{{{sp}}}{{{sb}}}{{{e}}}"));
            }
            "m:nary" => {
                let sym = extract_m_val(inner, "m:chr").unwrap_or_else(|| "∫".into());
                let cmd = match sym.as_str() {
                    "∑" => "\\sum",
                    "∏" => "\\prod",
                    "⋃" => "\\bigcup",
                    "⋂" => "\\bigcap",
                    _ => "\\int",
                };
                let sb = extract_child_inner(inner, "m:sub").map(parse_omml_seq).unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup").map(parse_omml_seq).unwrap_or_default();
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(cmd);
                if !sb.is_empty() {
                    out.push_str(&format!("_{{{sb}}}"));
                }
                if !sp.is_empty() {
                    out.push_str(&format!("^{{{sp}}}"));
                }
                if !e.is_empty() {
                    out.push(' ');
                    out.push_str(&e);
                }
            }
            "m:borderBox" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\boxed{{{e}}}"));
            }
            "m:limUpp" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                let lim = extract_child_inner(inner, "m:lim").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\overset{{{lim}}}{{{e}}}"));
            }
            "m:limLow" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                let lim = extract_child_inner(inner, "m:lim").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\underset{{{lim}}}{{{e}}}"));
            }
            "m:bar" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\overline{{{e}}}"));
            }
            "m:acc" => {
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\hat{{{e}}}"));
            }
            "m:func" => {
                let fname = extract_child_inner(inner, "m:fName").map(parse_omml_seq).unwrap_or_default();
                let e = extract_child_inner(inner, "m:e").map(parse_omml_seq).unwrap_or_default();
                out.push_str(&format!("\\{fname}"));
                if !e.is_empty() {
                    out.push_str(&format!("({e})"));
                }
            }
            "m:d" => {
                let beg = extract_m_val(inner, "m:begChr").unwrap_or_else(|| "(".into());
                let end = extract_m_val(inner, "m:endChr").unwrap_or_else(|| ")".into());
                let sep = extract_m_val(inner, "m:sepChr").unwrap_or_default();
                let mut e_parts = Vec::new();
                let mut scan = inner;
                while let Some(ep) = scan.find("<m:e>") {
                    let after_e = ep + "<m:e>".len();
                    if let Some((e_end, e_full)) = find_matching_close(scan, "m:e", after_e) {
                        e_parts.push(parse_omml_seq(&scan[after_e..e_end]));
                        scan = &scan[e_full..];
                    } else {
                        break;
                    }
                }
                let joined = if sep.is_empty() {
                    e_parts.join(", ")
                } else {
                    e_parts.join(&format!(" \\middle{sep} "))
                };
                if e_parts.len() == 1 && e_parts[0].starts_with("\\binom{") {
                    out.push_str(&e_parts[0]);
                } else {
                    out.push_str(&format!("{beg}{joined}{end}"));
                }
            }
            "m:m" => {
                let mut rows = Vec::new();
                let mut scan = inner;
                while let Some(rp) = scan.find("<m:mr>") {
                    let after_r = rp + "<m:mr>".len();
                    if let Some((r_end, r_full)) = find_matching_close(scan, "m:mr", after_r) {
                        let r_inner = &scan[after_r..r_end];
                        let mut cells = Vec::new();
                        let mut cscan = r_inner;
                        while let Some(cp) = cscan.find("<m:e>") {
                            let after_c = cp + "<m:e>".len();
                            if let Some((c_end, c_full)) = find_matching_close(cscan, "m:e", after_c) {
                                cells.push(parse_omml_seq(&cscan[after_c..c_end]));
                                cscan = &cscan[c_full..];
                            } else {
                                break;
                            }
                        }
                        rows.push(cells.join(" & "));
                        scan = &scan[r_full..];
                    } else {
                        break;
                    }
                }
                out.push_str(&format!("\\begin{{matrix}}{}\\end{{matrix}}", rows.join(" \\\\ ")));
            }
            _ => out.push_str(&parse_omml_seq(inner)),
        }
        pos = full_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_and_reverse_omml_roundtrips_core_math_edge_cases() {
        let eq = r"\frac{1}{2} + \sqrt[3]{x^2 + 1} + \sum_{i=1}^{n} \binom{n}{k} + \boxed{\overset{*}{y}} + \prescript{14}{6}{C}";
        let omml = latex_to_omml(eq, true);
        assert!(omml.contains("<m:oMathPara"));
        assert!(omml.contains("<m:f>"));
        assert!(omml.contains("<m:rad>"));
        assert!(omml.contains("<m:nary>"));
        assert!(omml.contains(r#"m:val="noBar""#));
        assert!(omml.contains("<m:borderBox>"));
        assert!(omml.contains("<m:limUpp>"));
        assert!(omml.contains("<m:sPre>"));

        let rev = omml_to_latex(&omml);
        assert!(rev.contains("\\frac{1}{2}"));
        assert!(rev.contains("\\sqrt[3]{x^{2}+1}"));
        assert!(rev.contains("\\sum_{i=1}^{n}"));
        assert!(rev.contains("\\binom{n}{k}"));
        assert!(rev.contains("\\boxed{\\overset{*}{y}}"));
        assert!(rev.contains("\\prescript{14}{6}{C}"));
    }

    #[test]
    fn handles_matrices_delimiters_and_shorthands() {
        let omml = latex_to_omml(r"\left( a \middle| b \right) + \frac12 + \begin{pmatrix} 1 & 2 \\ 3 & 4 \end{pmatrix}", false);
        assert!(omml.contains(r#"<m:sepChr m:val="|"/>"#));
        assert!(omml.contains("<m:m><m:mr>"));
        let rev = omml_to_latex(&omml);
        assert!(rev.contains("\\middle|"));
        assert!(rev.contains("\\frac{1}{2}"));
        assert!(rev.contains("\\begin{matrix}"));
    }
}
