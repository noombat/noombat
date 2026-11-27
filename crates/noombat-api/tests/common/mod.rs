// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Reading the inputs of a rendered page, for the test binaries that
//! declare this module.
//!
//! A string scan rather than a parser: it holds while `<input` appears only
//! as a tag and no input's attribute value holds a `>`.

/// The text of every `<input>` tag in `html`, from after `<input` to
/// before its `>`.
pub fn input_tags(html: &str) -> Vec<&str> {
    html.split("<input")
        .skip(1)
        .map(|rest| &rest[..rest.find('>').expect("an input tag is closed")])
        .collect()
}

/// Whether one of `tags` carries every attribute in `wanted`, each
/// written as the templates write it.
pub fn has_input(tags: &[&str], wanted: &[&str]) -> bool {
    tags.iter().any(|tag| {
        let present: Vec<&str> = tag
            .split_whitespace()
            .map(|token| token.trim_end_matches('/'))
            .collect();
        wanted.iter().all(|attribute| present.contains(attribute))
    })
}
