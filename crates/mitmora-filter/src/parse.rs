//! The expression grammar.
//!
//! ```text
//! sequence := or (or)*              juxtaposition is AND, binding weakest of all
//! or       := and ('|' and)*
//! and      := unary ('&' unary)*
//! unary    := '!'* atom
//! atom     := '(' sequence ')' | '~' name [value] | value
//! value    := quoted | word          a bare value is a URL regex (`~u`)
//! ```
//!
//! A word runs until whitespace or one of `()~'"`, so `a&b` and `a|b` are single words, as in
//! mitmproxy. `!`, `&` and `|` are operators only where one can stand and an operand follows;
//! elsewhere they start a word, which is what pyparsing's backtracking amounts to. Quoted values
//! unescape `\t`, `\n`, `\f`, `\r` and `\0` and drop the backslash before any other character,
//! as pyparsing's `QuotedString` does (mitmproxy quirk: `"a\.b"` is the regex `a.b`).

use crate::error::{ErrorKind, ParseError};
use crate::predicate::{Predicate, ValueKind, lookup};
use crate::subject::Subject;

/// Deepest nesting of parentheses and `!`.
pub const MAX_DEPTH: usize = 64;

/// pyparsing's default whitespace.
const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// A parsed expression.
#[derive(Clone, Debug)]
pub(crate) enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Test(Predicate),
}

impl Node {
    pub(crate) fn matches(&self, subject: &Subject<'_>) -> bool {
        match self {
            Node::And(nodes) => nodes.iter().all(|node| node.matches(subject)),
            Node::Or(nodes) => nodes.iter().any(|node| node.matches(subject)),
            Node::Not(node) => !node.matches(subject),
            Node::Test(predicate) => predicate.matches(subject),
        }
    }

    pub(crate) fn inspects_body(&self) -> bool {
        match self {
            Node::And(nodes) | Node::Or(nodes) => nodes.iter().any(Node::inspects_body),
            Node::Not(node) => node.inspects_body(),
            Node::Test(predicate) => matches!(predicate, Predicate::Body(_, _)),
        }
    }
}

/// Parses a whole expression.
pub(crate) fn parse(text: &str) -> Result<Node, ParseError> {
    let mut parser = Parser {
        text,
        pos: 0,
        depth: 0,
    };
    if parser.peek().is_none() {
        return Err(parser.error_here(ErrorKind::Empty));
    }
    let node = parser.sequence()?;
    match parser.peek() {
        None => Ok(node),
        Some(c) => Err(parser.error_here(ErrorKind::Unexpected(c))),
    }
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    /// The next character after whitespace (which is skipped).
    fn peek(&mut self) -> Option<char> {
        let rest = &self.text[self.pos..];
        let trimmed = rest.trim_start_matches(WHITESPACE);
        self.pos += rest.len() - trimmed.len();
        trimmed.chars().next()
    }

    fn eat(&mut self, expected: char) -> bool {
        let found = self.peek() == Some(expected);
        if found {
            self.pos += expected.len_utf8();
        }
        found
    }

    /// Consumes the operator `op` (`!`, `&` or `|`) if one is next. Like pyparsing, which
    /// backtracks when no operand follows, an operator before the end or a `)` is not one: it
    /// is then read as a word, so `| ~q` is the URL regex `|` and `~q`.
    fn operator(&mut self, op: char) -> bool {
        if self.peek() != Some(op) {
            return false;
        }
        let after = self.text[self.pos + op.len_utf8()..].trim_start_matches(WHITESPACE);
        let operand_follows = !matches!(after.chars().next(), None | Some(')'));
        if operand_follows {
            self.pos += op.len_utf8();
        }
        operand_follows
    }

    fn error_here(&self, kind: ErrorKind) -> ParseError {
        ParseError::new(self.text, self.pos, kind)
    }

    fn sequence(&mut self) -> Result<Node, ParseError> {
        let mut nodes = vec![self.or()?];
        while !matches!(self.peek(), None | Some(')')) {
            nodes.push(self.or()?);
        }
        Ok(combine(nodes, Node::And))
    }

    fn or(&mut self) -> Result<Node, ParseError> {
        let mut nodes = vec![self.and()?];
        while self.operator('|') {
            nodes.push(self.and()?);
        }
        Ok(combine(nodes, Node::Or))
    }

    fn and(&mut self) -> Result<Node, ParseError> {
        let mut nodes = vec![self.unary()?];
        while self.operator('&') {
            nodes.push(self.unary()?);
        }
        Ok(combine(nodes, Node::And))
    }

    fn unary(&mut self) -> Result<Node, ParseError> {
        let mut negations = 0;
        while self.operator('!') {
            negations += 1;
            self.enter()?;
        }
        let mut node = self.atom()?;
        for _ in 0..negations {
            node = Node::Not(Box::new(node));
            self.depth -= 1;
        }
        Ok(node)
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        match self.depth > MAX_DEPTH {
            true => Err(self.error_here(ErrorKind::TooDeep)),
            false => Ok(()),
        }
    }

    fn atom(&mut self) -> Result<Node, ParseError> {
        let start = self.pos;
        match self.peek() {
            None | Some(')') => Err(self.error_here(ErrorKind::ExpectedFilter)),
            Some('(') => {
                let open = self.pos;
                self.pos += 1;
                self.enter()?;
                let node = self.sequence()?;
                if !self.eat(')') {
                    return Err(ParseError::new(
                        self.text,
                        open,
                        ErrorKind::UnclosedParenthesis,
                    ));
                }
                self.depth -= 1;
                Ok(node)
            }
            Some('~') => self.filter(),
            Some(_) => {
                let value = self.value()?.unwrap_or_default();
                url(&value).map_err(|kind| ParseError::new(self.text, start, kind))
            }
        }
    }

    /// `~name` and its value; the cursor is on the `~`.
    fn filter(&mut self) -> Result<Node, ParseError> {
        let start = self.pos;
        self.pos += 1;
        let rest = &self.text[self.pos..];
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let name = &rest[..name_len];
        let error = |kind| ParseError::new(self.text, start, kind);
        let filter =
            lookup(name).ok_or_else(|| error(ErrorKind::UnknownFilter(name.to_owned())))?;
        self.pos += name_len;
        let next = self.text[self.pos..].chars().next();
        let separated = next.is_none_or(|c| WHITESPACE.contains(&c));
        let mut value_start = start;
        let value = match filter.value {
            // More lenient than mitmproxy, which wants whitespace here too: `(~q)`, `~q&~s`.
            ValueKind::None if separated || matches!(next, Some('(' | ')' | '&' | '|' | '~')) => {
                String::new()
            }
            ValueKind::None => {
                return Err(self.error_here(ErrorKind::Unexpected(next.unwrap_or_default())));
            }
            _ if !separated => {
                return Err(self.error_here(ErrorKind::MissingValue(filter.code)));
            }
            ValueKind::Number => self.number(filter.code)?,
            ValueKind::Regex => {
                self.peek();
                value_start = self.pos;
                self.value()?
                    .ok_or_else(|| self.error_here(ErrorKind::MissingValue(filter.code)))?
            }
        };
        Predicate::build(filter.code, &value)
            .map(Node::Test)
            .map_err(|kind| ParseError::new(self.text, value_start, kind))
    }

    fn number(&mut self, code: &'static str) -> Result<String, ParseError> {
        let next = self.peek();
        let rest = &self.text[self.pos..];
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits == 0 {
            let kind = match next {
                None | Some('(' | ')' | '~') => ErrorKind::MissingValue(code),
                Some(_) => ErrorKind::InvalidStatusCode,
            };
            return Err(self.error_here(kind));
        }
        self.pos += digits;
        Ok(rest[..digits].to_owned())
    }

    /// A quoted string or a word at the cursor; `None` if neither starts here.
    fn value(&mut self) -> Result<Option<String>, ParseError> {
        let rest = &self.text[self.pos..];
        match rest.chars().next() {
            Some(quote @ ('"' | '\'')) => self.quoted(quote).map(Some),
            None | Some('(' | ')' | '~') => Ok(None),
            Some(_) => {
                let len = rest
                    .find(|c: char| WHITESPACE.contains(&c) || "()~'\"".contains(c))
                    .unwrap_or(rest.len());
                self.pos += len;
                Ok(Some(rest[..len].to_owned()))
            }
        }
    }

    fn quoted(&mut self, quote: char) -> Result<String, ParseError> {
        let start = self.pos;
        let mut chars = self.text[start + 1..].char_indices();
        let mut value = String::new();
        while let Some((index, c)) = chars.next() {
            let unescaped = match c {
                '\n' | '\r' => break,
                '\\' => match chars.next() {
                    None | Some((_, '\n')) => break,
                    Some((_, escaped)) => unescape(escaped),
                },
                c if c == quote => {
                    self.pos = start + 1 + index + quote.len_utf8();
                    return Ok(value);
                }
                c => c,
            };
            value.push(unescaped);
        }
        Err(ParseError::new(self.text, start, ErrorKind::UnclosedQuote))
    }
}

/// The character `\c` stands for inside quotes.
fn unescape(c: char) -> char {
    match c {
        't' => '\t',
        'n' => '\n',
        'f' => '\u{c}',
        'r' => '\r',
        '0' => '\0',
        other => other,
    }
}

fn url(value: &str) -> Result<Node, ErrorKind> {
    Predicate::build("u", value).map(Node::Test)
}

/// A single node as it is, several joined.
fn combine(nodes: Vec<Node>, join: fn(Vec<Node>) -> Node) -> Node {
    match <[Node; 1]>::try_from(nodes) {
        Ok([node]) => node,
        Err(nodes) => join(nodes),
    }
}
