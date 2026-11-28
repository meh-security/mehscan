use std::collections::BTreeMap;

use ast_grep_core::{
    Matcher, Pattern, matcher::PatternNode, meta_var::MetaVariable, tree_sitter::LanguageExt,
};
use ast_grep_language::SupportLang;

use super::compiler::CompiledRule;

pub(super) fn literal_method(pattern: &Pattern, language: SupportLang) -> Option<&str> {
    let grammar = language.get_ts_language();
    let PatternNode::Internal { kind_id, children } = &pattern.node else {
        return None;
    };
    if grammar.node_kind_for_id(*kind_id)? != "call_expression" {
        return None;
    }
    let PatternNode::Internal { kind_id, children } = children.first()? else {
        return None;
    };
    if grammar.node_kind_for_id(*kind_id)? != "member_expression" {
        return None;
    }
    match children.last()? {
        PatternNode::Terminal {
            kind_id,
            is_named: true,
            text,
        } if grammar.node_kind_for_id(*kind_id)? == "property_identifier" => Some(text),
        _ => None,
    }
}

/// Patterns are compiled with Smart strictness for one language. Keep literal
/// tokens, node kinds and repeated capture constraints in the comparison.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Internal(u16, Vec<Shape>),
    Terminal(u16, bool, String),
    Capture(usize, bool),
    Dropped(bool),
    MultiCapture(usize),
    Multiple,
}

fn shape<'a>(node: &'a PatternNode, names: &mut BTreeMap<(bool, &'a str), usize>) -> Shape {
    match node {
        PatternNode::Internal { kind_id, children } => Shape::Internal(
            *kind_id,
            children.iter().map(|node| shape(node, names)).collect(),
        ),
        PatternNode::Terminal {
            kind_id,
            is_named,
            text,
        } => Shape::Terminal(*kind_id, *is_named, text.clone()),
        PatternNode::MetaVar { meta_var } => {
            let next = names.len();
            match meta_var {
                MetaVariable::Capture(name, named) => {
                    Shape::Capture(*names.entry((false, name)).or_insert(next), *named)
                }
                MetaVariable::MultiCapture(name) => {
                    Shape::MultiCapture(*names.entry((true, name)).or_insert(next))
                }
                MetaVariable::Dropped(named) => Shape::Dropped(*named),
                MetaVariable::Multiple => Shape::Multiple,
            }
        }
    }
}

pub(super) fn assign_shared_searches(rules: &mut [CompiledRule]) {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (rule_index, rule) in rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.rule.cwe.iter().any(|cwe| cwe == "CWE-89"))
    {
        for (pattern_index, pattern) in rule.patterns.iter().enumerate() {
            let root_kinds = pattern
                .pattern
                .potential_kinds()
                .map(|kinds| kinds.iter().collect::<Vec<_>>());
            let shape = shape(&pattern.pattern.node, &mut BTreeMap::new());
            groups
                .entry((root_kinds, shape))
                .or_default()
                .push((rule_index, pattern_index));
        }
    }
    for (group, references) in groups
        .into_values()
        .filter(|group| group.len() > 1)
        .enumerate()
    {
        for (rule, pattern) in references {
            rules[rule].patterns[pattern].shared_search = Some(group);
        }
    }
}
