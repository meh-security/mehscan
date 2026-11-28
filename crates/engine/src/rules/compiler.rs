use ast_grep_core::Pattern;
use ast_grep_language::SupportLang;
use mehscan_core::{Language, PatternSpec, Rule};

use crate::EngineError;

pub(crate) struct CompiledPattern {
    pub pattern: Pattern,
    pub specification: PatternSpec,
    pub required_source_text: Option<String>,
    pub required_method: Option<String>,
    pub shared_search: Option<usize>,
}

pub(crate) struct CompiledRule {
    pub rule: Rule,
    pub patterns: Vec<CompiledPattern>,
}

pub(crate) fn compile_for_language(
    rules: &[Rule],
    language: Language,
) -> Result<Vec<CompiledRule>, EngineError> {
    let parser_language = parser_language(language);
    let mut compiled = rules
        .iter()
        .filter(|rule| rule.language == language && rule.match_spec.native_captures.is_empty())
        .map(|rule| {
            let patterns = rule
                .match_spec
                .any
                .iter()
                .map(|specification| {
                    let pattern = match (&specification.context, &specification.selector) {
                        (Some(context), Some(selector)) => {
                            Pattern::contextual(context, selector, parser_language)
                        }
                        (None, None) => Pattern::try_new(&specification.pattern, parser_language),
                        _ => unreachable!("rule validation requires context and selector together"),
                    }
                    .map_err(|error| {
                        EngineError(format!(
                            "rule {} pattern {:?} is invalid: {error}",
                            rule.id, specification.pattern
                        ))
                    })?;
                    for capture in specification.captures.values() {
                        if !pattern.defined_vars().contains(capture.as_str()) {
                            return Err(EngineError(format!(
                                "rule {} references undefined capture {capture}",
                                rule.id
                            )));
                        }
                    }
                    let required_method = (matches!(
                        language,
                        Language::Javascript | Language::Typescript | Language::Tsx
                    ) && rule.cwe.iter().any(|cwe| cwe == "CWE-89"))
                    .then(|| super::sql_patterns::literal_method(&pattern, parser_language))
                    .flatten()
                    .map(str::to_string);
                    let required_source_text = required_source_text(&specification.pattern)
                        .or_else(|| required_method.clone());
                    Ok(CompiledPattern {
                        pattern,
                        specification: specification.clone(),
                        required_source_text,
                        required_method,
                        shared_search: None,
                    })
                })
                .collect::<Result<Vec<_>, EngineError>>()?;
            Ok(CompiledRule {
                rule: rule.clone(),
                patterns,
            })
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    super::sql_patterns::assign_shared_searches(&mut compiled);
    Ok(compiled)
}

fn required_source_text(pattern: &str) -> Option<String> {
    let bytes = pattern.as_bytes();
    let mut candidates = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor].is_ascii_alphabetic() || bytes[cursor] == b'_' {
            let start = cursor;
            cursor += 1;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
            {
                cursor += 1;
            }
            if start > 0 && bytes[start - 1] == b'$' {
                continue;
            }
            let token = &pattern[start..cursor];
            if token.len() >= 3 && !is_syntax_keyword(token) {
                candidates.push(token);
            }
        } else {
            cursor += 1;
        }
    }
    candidates
        .into_iter()
        .max_by_key(|candidate| candidate.len())
        .map(str::to_string)
}

fn is_syntax_keyword(token: &str) -> bool {
    matches!(
        token,
        "new"
            | "await"
            | "async"
            | "return"
            | "true"
            | "false"
            | "null"
            | "None"
            | "nil"
            | "class"
            | "func"
            | "package"
            | "void"
    )
}

pub(crate) fn parser_language(language: Language) -> SupportLang {
    match language {
        Language::C => SupportLang::C,
        Language::Cpp => SupportLang::Cpp,
        Language::Csharp => SupportLang::CSharp,
        Language::Java => SupportLang::Java,
        Language::Kotlin => SupportLang::Kotlin,
        Language::Javascript => SupportLang::JavaScript,
        Language::Typescript => SupportLang::TypeScript,
        Language::Tsx => SupportLang::Tsx,
        Language::Python => SupportLang::Python,
        Language::Php => SupportLang::PhpMixed,
        Language::Ruby => SupportLang::Ruby,
        Language::Go => SupportLang::Go,
        Language::Rust => SupportLang::Rust,
    }
}

#[cfg(test)]
mod tests {
    use super::{compile_for_language, required_source_text};
    use mehscan_core::Language;

    #[test]
    fn owned_frontends_keep_metadata_without_discarded_pattern_work() {
        let rules = crate::rules::load_builtin_rules().unwrap();
        let mut skipped = 0;
        for language in rules
            .iter()
            .map(|rule| rule.language)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let compiled = compile_for_language(&rules, language).unwrap();
            for rule in rules.iter().filter(|r| r.language == language) {
                if !rule.match_spec.native_captures.is_empty() {
                    skipped += 1;
                    assert!(!compiled.iter().any(|r| r.rule.id == rule.id));
                } else {
                    assert!(compiled.iter().any(|r| r.rule.id == rule.id));
                }
            }
        }
        assert_eq!(skipped, 17);
        // Other language adapters and conditional Java persistence are unaffected.
        for (language, id) in [
            (Language::Java, "java-database-query"),
            (Language::Javascript, "javascript-html-output"),
        ] {
            let rule = rules
                .iter()
                .find(|rule| rule.id == id && rule.language == language)
                .unwrap();
            assert!(!rule.match_spec.any.is_empty());
        }
    }

    #[test]
    fn sql_literals_and_shared_shapes_preserve_rule_specific_captures() {
        let rules = crate::rules::load_builtin_rules().unwrap();
        let node = compile_for_language(&rules, Language::Typescript).unwrap();
        let prisma = node
            .iter()
            .find(|rule| rule.rule.id == "typescript-database-query")
            .unwrap();
        for pattern in &prisma.patterns[4..] {
            let method = pattern.required_method.as_deref().unwrap();
            assert!(matches!(method, "$queryRawUnsafe" | "$executeRawUnsafe"));
            assert_eq!(pattern.required_source_text.as_deref(), Some(method));
        }

        let php = compile_for_language(&rules, Language::Php).unwrap();
        for index in 0..2 {
            let pdo = &php
                .iter()
                .find(|rule| rule.rule.id == "php-pdo-query")
                .unwrap()
                .patterns[index];
            let mysqli = &php
                .iter()
                .find(|rule| rule.rule.id == "php-mysqli-method-query")
                .unwrap()
                .patterns[index];
            assert!(pdo.shared_search.is_some());
            assert_eq!(pdo.shared_search, mysqli.shared_search);
        }

        let go = compile_for_language(&rules, Language::Go).unwrap();
        let pgx = &go
            .iter()
            .find(|rule| rule.rule.id == "go-extended-pgx-query")
            .unwrap()
            .patterns[0];
        let parameters = &go
            .iter()
            .find(|rule| rule.rule.id == "go-sql-parameterization")
            .unwrap()
            .patterns[0];
        assert!(pgx.shared_search.is_some());
        assert_eq!(pgx.shared_search, parameters.shared_search);
        assert_ne!(
            pgx.specification.captures,
            parameters.specification.captures
        );
    }

    #[test]
    fn extracts_only_literal_pattern_identifiers() {
        assert_eq!(
            required_source_text("child_process.execFile($COMMAND, $$$ARGUMENTS)").as_deref(),
            Some("child_process")
        );
        assert_eq!(
            required_source_text("$RESPONSE.WriteAsync($CONTENT)").as_deref(),
            Some("WriteAsync")
        );
        assert_eq!(required_source_text("$OBJECT[$KEY]"), None);
    }
}
