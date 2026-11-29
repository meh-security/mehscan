use std::{collections::BTreeMap, ops::Range, time::Instant};

use ast_grep_core::{AstGrep, tree_sitter::StrDoc};
use ast_grep_language::SupportLang;
use mehscan_core::Language;

// Tree-sitter does not expose allocated bytes. Charge a node estimate plus the
// copied source so optional reuse stays bounded as the project grows.
const RETAINED_BYTES: usize = 8 * 1024 * 1024;
const ESTIMATED_NODE_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ParseTiming {
    pub calls: usize,
    pub reused: usize,
    pub microseconds: u128,
}

impl ParseTiming {
    pub fn parse(
        &mut self,
        source: &str,
        grammar: SupportLang,
    ) -> Result<StrDoc<SupportLang>, String> {
        let started = Instant::now();
        let result = StrDoc::try_new(source, grammar);
        self.calls += 1;
        self.microseconds += started.elapsed().as_micros();
        result
    }
}

pub(super) struct ParsedNodeDocument {
    pub ast: AstGrep<StrDoc<SupportLang>>,
    pub issues: Vec<Range<usize>>,
    estimated_bytes: usize,
}

impl ParsedNodeDocument {
    pub fn new(doc: StrDoc<SupportLang>, language: Language) -> Self {
        let root = doc.tree.root_node();
        let estimated_bytes = doc
            .src
            .len()
            .saturating_add(root.descendant_count().saturating_mul(ESTIMATED_NODE_BYTES));
        let has_error = root.has_error();
        let ast = AstGrep::doc(doc);
        let issues = if has_error {
            ast.root()
                .dfs()
                .filter(|node| super::typescript_syntax::unsupported_error(node, language))
                .map(|node| node.range())
                .collect()
        } else {
            Vec::new()
        };
        Self {
            ast,
            issues,
            estimated_bytes,
        }
    }
}

#[derive(Default)]
pub(super) struct NodeParseCache {
    documents: BTreeMap<String, ParsedNodeDocument>,
    estimated_bytes: usize,
}

impl NodeParseCache {
    pub fn retain(&mut self, path: &str, document: ParsedNodeDocument) {
        let bytes = self
            .estimated_bytes
            .saturating_add(document.estimated_bytes);
        if bytes <= RETAINED_BYTES && !self.documents.contains_key(path) {
            self.documents.insert(path.to_string(), document);
            self.estimated_bytes = bytes;
        }
    }

    pub fn take(&mut self, path: &str) -> Option<ParsedNodeDocument> {
        let document = self.documents.remove(path)?;
        self.estimated_bytes -= document.estimated_bytes;
        Some(document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retaining_documents_respects_the_budget_and_releases_it_on_take() {
        let parse = || {
            ParsedNodeDocument::new(
                StrDoc::new("export const value = 1;", SupportLang::TypeScript),
                Language::Typescript,
            )
        };
        let mut cache = NodeParseCache::default();
        let mut document = parse();
        document.estimated_bytes = RETAINED_BYTES;
        cache.retain("large.ts", document);
        cache.retain("small.ts", parse());
        assert!(cache.take("small.ts").is_none());
        assert!(cache.take("large.ts").is_some());
        cache.retain("small.ts", parse());
        assert!(cache.take("small.ts").is_some());
    }

    #[test]
    fn reused_typescript_documents_keep_the_original_parse_ranges() {
        for source in [
            "export const value = 1;",
            "export const value = (1;",
            "export type * from './types';",
        ] {
            let document = ParsedNodeDocument::new(
                StrDoc::new(source, SupportLang::TypeScript),
                Language::Typescript,
            );
            let expected: Vec<_> = document
                .ast
                .root()
                .dfs()
                .filter(|node| {
                    super::super::typescript_syntax::unsupported_error(node, Language::Typescript)
                })
                .map(|node| node.range())
                .collect();
            let mut cache = NodeParseCache::default();
            cache.retain("fixture.ts", document);
            assert_eq!(cache.take("fixture.ts").unwrap().issues, expected);
            assert_eq!(cache.estimated_bytes, 0);
        }
    }
}
