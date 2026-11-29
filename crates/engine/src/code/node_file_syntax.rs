use std::collections::BTreeSet;

use ast_grep_core::{Node, tree_sitter::StrDoc};
use ast_grep_language::SupportLang;

type Ast<'tree> = Node<'tree, StrDoc<SupportLang>>;

/// Candidate nodes in source traversal order. Each consumer still resolves
/// names with its own lexical scope and ownership checks.
#[derive(Default)]
pub(super) struct NodeFileSyntax<'tree> {
    pub calls: Vec<Ast<'tree>>,
    pub members: Vec<Ast<'tree>>,
    pub imports: Vec<Ast<'tree>>,
    pub variables: Vec<Ast<'tree>>,
    pub writes: Vec<Ast<'tree>>,
    pub scopes: Vec<Ast<'tree>>,
}

impl<'tree> NodeFileSyntax<'tree> {
    pub fn new(root: &Ast<'tree>) -> Self {
        let mut syntax = Self::default();
        for node in root.dfs() {
            let group = match node.kind().as_ref() {
                "member_expression" | "subscript_expression" => &mut syntax.members,
                "import_statement" => &mut syntax.imports,
                "variable_declarator" => &mut syntax.variables,
                "assignment_expression"
                | "augmented_assignment_expression"
                | "update_expression" => &mut syntax.writes,
                "unary_expression"
                    if node.field("operator").is_some_and(|n| n.text() == "delete") =>
                {
                    &mut syntax.writes
                }
                "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "generator_function"
                | "generator_function_declaration"
                | "method_definition"
                | "class_declaration"
                | "catch_clause" => &mut syntax.scopes,
                kind if is_call(kind) => &mut syntax.calls,
                _ => continue,
            };
            group.push(node);
        }
        syntax
    }

    pub fn binding_nodes(&self) -> impl Iterator<Item = &Ast<'tree>> {
        self.imports
            .iter()
            .chain(&self.variables)
            .chain(&self.writes)
            .chain(&self.scopes)
    }

    pub fn called_methods(&self) -> BTreeSet<String> {
        self.calls
            .iter()
            .filter(|node| node.kind().as_ref() == "call_expression")
            .filter_map(|node| node.field("function"))
            .filter(|node| node.kind().as_ref() == "member_expression")
            .filter_map(|node| node.field("property"))
            .map(|node| node.text().into_owned())
            .collect()
    }
}

pub(super) fn is_call(kind: &str) -> bool {
    matches!(
        kind,
        "call"
            | "call_expression"
            | "function_call_expression"
            | "invocation_expression"
            | "object_creation_expression"
    )
}
